// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a finding leads to: fail-closed actions (32 §5.2, 34 §9) and
//! content-free alerts (32 §6, OPS-007).

use std::collections::{BTreeMap, BTreeSet};

use candor_log::codes::HostRole;

use crate::agent::ActionSink;
use crate::catalogue::{CheckId, is_local_only};
use crate::outcome::{Code, Outcome, Status};

/// A fail-closed action. How it is carried out is the [`ActionSink`]'s job.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Action {
    /// Stop C-06: the onion shows as unreachable.
    StopSourceWeb,
    /// Accept no new envelopes and seal nothing (F10, F22).
    RefuseNewEnvelopes,
    /// Refuse new submissions before reading bodies (F6, F21).
    RefuseNewSubmissions,
    /// Stop the service whose cryptography failed (F3).
    StopCryptoService,
    /// Trust-path units may not start (F17).
    RefuseTrustPathStart,
    /// Close intake for each channel whose keys the finding touches (F5). A
    /// result names no channel: the sink closes all it cannot rule out.
    CloseChannelIntake,
    /// Audit checkpoints wait until the time is right again (F10, FAIL-009).
    PauseAuditCheckpoints,
    /// Power the intake host off (PHYS-007).
    PowerOff,
}

fn actions(check: CheckId, host: HostRole, o: Outcome) -> &'static [Action] {
    use Action as A;
    use CheckId as C;
    if o.status() != Status::Fail {
        return &[];
    }
    match (host, check) {
        (
            HostRole::Intake,
            // "Intake shows unreachable" (32 §5.2): an unanswered control
            // socket does not mean the onion is down.
            C::TorDaemon
            | C::TorConfigHash
            | C::NetEgress
            | C::NetListeners
            | C::SecretPlacement
            | C::LoggingConfig
            | C::PlatformManifest
            | C::RunningManifest
            | C::Packages
            | C::Attestation
            | C::ConfigChecker,
        ) => &[A::StopSourceWeb],
        (HostRole::Intake, C::CryptoSelftest) => &[A::StopSourceWeb, A::StopCryptoService],
        (HostRole::Intake, C::SecurityFloor) => &[A::StopSourceWeb, A::RefuseTrustPathStart],
        (
            HostRole::Intake,
            C::ClockOffset | C::ClockIndependentFloor | C::KdSnapshotAge | C::KeyAvailability,
        ) => &[A::RefuseNewEnvelopes],
        (HostRole::Intake, C::DiskFree | C::QueueCapacity | C::IntakeChaff) => {
            &[A::RefuseNewSubmissions]
        }
        // Powering off cannot be undone remotely: only on a real alarm.
        (HostRole::Intake, C::Intrusion) if o.code() == Code::Alarm => &[A::PowerOff],
        (HostRole::Core, C::CryptoSelftest) => &[A::StopCryptoService],
        (HostRole::Core, C::SecurityFloor) => &[A::RefuseTrustPathStart],
        // F5. F5b to F5d let intake continue for `keys.availability`, but its
        // result cannot tell the rows apart: the strictest one is taken.
        (HostRole::Core, C::EpochRunway | C::KeyAvailability) => &[A::CloseChannelIntake],
        (HostRole::Core, C::ClockOffset) => &[A::PauseAuditCheckpoints],
        _ => &[],
    }
}

/// Findings of 34 F13 and PHYS-007: passing again is not enough, an operator
/// has to release them after incident response. A check that merely could not
/// run releases by itself once it passes.
fn latches(check: CheckId, o: Outcome) -> bool {
    use CheckId as C;
    o.code() != Code::Unavailable
        && matches!(
            check,
            C::TorConfigHash
                | C::NetEgress
                | C::NetListeners
                | C::SecretPlacement
                | C::LoggingConfig
                | C::PlatformManifest
                | C::RunningManifest
                | C::Packages
                | C::Attestation
                | C::ConfigChecker
                | C::Intrusion
        )
}

/// The fail-closed state of one host.
#[derive(Debug, Default)]
pub struct FailClosed {
    failing: BTreeMap<CheckId, &'static [Action]>,
    latched: BTreeMap<CheckId, &'static [Action]>,
    applied: BTreeSet<Action>,
}

impl FailClosed {
    /// Record the newest result of a check.
    pub fn observe(&mut self, check: CheckId, host: HostRole, o: Outcome) {
        let needed = actions(check, host, o);
        if needed.is_empty() {
            self.failing.remove(&check);
            return;
        }
        self.failing.insert(check, needed);
        if latches(check, o) {
            self.latched.insert(check, needed);
        }
    }

    /// Operator release after incident response. It does nothing to a check that
    /// still fails.
    pub fn clear_latch(&mut self, check: CheckId) {
        if !self.failing.contains_key(&check) {
            self.latched.remove(&check);
        }
    }

    /// Apply every held action again and release the rest. Returns how many
    /// calls failed; they are retried next time.
    pub fn enforce(&mut self, sink: &mut dyn ActionSink) -> usize {
        let held: BTreeSet<Action> = self
            .failing
            .values()
            .chain(self.latched.values())
            .flat_map(|a| a.iter().copied())
            .collect();
        let mut failed = 0usize;
        for &a in &held {
            // Recorded before the call: a partly applied action is released too.
            self.applied.insert(a);
            if sink.apply(a).is_err() {
                failed = failed.saturating_add(1);
            }
        }
        let release: Vec<Action> = self.applied.difference(&held).copied().collect();
        for a in release {
            if sink.release(a).is_ok() {
                self.applied.remove(&a);
            } else {
                failed = failed.saturating_add(1);
            }
        }
        failed
    }
}

/// Who receives an alert (32 §6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// SECURITY_OFFICER and SYS_ADMIN, immediately.
    SecurityAndSysAdminNow,
    /// SYS_ADMIN.
    SysAdmin,
    /// Daily digest.
    DailyDigest,
    /// CHANNEL_OWNER and OVERSIGHT.
    ChannelOwnerAndOversight,
}

/// An alert: nothing but closed values (ADR-017).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Alert {
    /// Check.
    pub check: CheckId,
    /// Host role.
    pub host: HostRole,
    /// Reason code.
    pub code: Code,
    /// Recipients.
    pub route: Route,
}

/// The alert a result raises, if any. Local-only results raise none: an alert
/// would carry the state off the host.
#[must_use]
pub fn alert(check: CheckId, host: HostRole, o: Outcome) -> Option<Alert> {
    use CheckId as C;
    if o.status() == Status::Ok
        || is_local_only(check)
        // One or two failed probes are not yet an outage (32 §5.2).
        || o.code() == Code::ProbeFailed
    {
        return None;
    }
    let privacy_critical = matches!(
        check,
        C::NetEgress
            | C::LoggingConfig
            | C::SecretPlacement
            | C::TorConfigHash
            | C::CryptoSelftest
            | C::PlatformManifest
            | C::RunningManifest
            | C::Packages
            | C::Attestation
    );
    let route = match check {
        // "Could not run" is an operational fault, not a governance finding.
        _ if o == Outcome::UNAVAILABLE && !privacy_critical => Route::SysAdmin,
        C::EpochRunway | C::HolderLoss | C::OperatorStatement | C::Custody => {
            Route::ChannelOwnerAndOversight
        }
        _ if o.status() == Status::Warn => Route::DailyDigest,
        _ if privacy_critical => Route::SecurityAndSysAdminNow,
        _ => Route::SysAdmin,
    };
    Some(Alert {
        check,
        host,
        code: o.code(),
        route,
    })
}
