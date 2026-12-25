// SPDX-License-Identifier: AGPL-3.0-or-later
//! The whole action, latch and alert-route tables (32 §5.2 and §6, 34 §9). Each
//! table covers every check, so a row cannot be added or lost unnoticed.
#![allow(clippy::unwrap_used)]

use candor_health::{
    Action, ActionSink, CheckId, Code, FailClosed, Outcome, Route, SinkError, Status, alert,
};
use candor_log::codes::HostRole;

#[derive(Default)]
struct Sink(Vec<Action>);
impl ActionSink for Sink {
    fn apply(&mut self, a: Action) -> Result<(), SinkError> {
        if !self.0.contains(&a) {
            self.0.push(a);
        }
        Ok(())
    }
    fn release(&mut self, a: Action) -> Result<(), SinkError> {
        self.0.retain(|x| *x != a);
        Ok(())
    }
}

const HOSTS: [HostRole; 3] = [HostRole::Intake, HostRole::Core, HostRole::Monitor];

/// What a FAIL of `check` on `host` must do.
fn expected(host: HostRole, check: CheckId) -> Vec<Action> {
    use Action as A;
    use CheckId as C;
    match (host, check) {
        (
            HostRole::Intake,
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
        ) => vec![A::StopSourceWeb],
        (HostRole::Intake, C::CryptoSelftest) => vec![A::StopSourceWeb, A::StopCryptoService],
        (HostRole::Intake, C::SecurityFloor) => vec![A::StopSourceWeb, A::RefuseTrustPathStart],
        // F10, F22 and F5. F5b lets intake continue for the same check; the
        // result cannot tell the rows apart (README).
        (
            HostRole::Intake,
            C::ClockOffset | C::ClockIndependentFloor | C::KdSnapshotAge | C::KeyAvailability,
        ) => vec![A::RefuseNewEnvelopes],
        (HostRole::Intake, C::DiskFree | C::QueueCapacity | C::IntakeChaff) => {
            vec![A::RefuseNewSubmissions]
        }
        (HostRole::Intake, C::Intrusion) => vec![A::PowerOff],
        (HostRole::Core, C::CryptoSelftest) => vec![A::StopCryptoService],
        (HostRole::Core, C::SecurityFloor) => vec![A::RefuseTrustPathStart],
        (HostRole::Core, C::EpochRunway | C::KeyAvailability) => vec![A::CloseChannelIntake],
        // F10, FAIL-009.
        (HostRole::Core, C::ClockOffset) => vec![A::PauseAuditCheckpoints],
        _ => Vec::new(),
    }
}

fn fail_of(check: CheckId) -> Outcome {
    Outcome::fail(if check == CheckId::Intrusion {
        Code::Alarm
    } else {
        Code::CheckFailed
    })
}

/// The actions in force after observing `seen` in order.
fn held(host: HostRole, check: CheckId, seen: &[Outcome]) -> Vec<Action> {
    let (mut state, mut sink) = (FailClosed::default(), Sink::default());
    for &o in seen {
        state.observe(check, host, o);
        assert_eq!(state.enforce(&mut sink), 0);
    }
    sink.0.sort();
    sink.0
}

#[test]
fn every_failing_check_takes_exactly_its_actions() {
    for host in HOSTS {
        for &check in CheckId::ALL {
            let mut want = expected(host, check);
            want.sort();
            assert_eq!(
                held(host, check, &[fail_of(check)]),
                want,
                "{host:?} {check:?}"
            );
            // "Could not run" acts the same, but never powers a host off.
            want.retain(|a| *a != Action::PowerOff);
            assert_eq!(
                held(host, check, &[Outcome::UNAVAILABLE]),
                want,
                "unavailable {host:?} {check:?}"
            );
            for o in [
                Outcome::OK,
                Outcome::new(Status::Warn, Code::CheckFailed, None),
            ] {
                assert_eq!(held(host, check, &[o]), [], "{host:?} {check:?}");
            }
        }
    }
}

#[test]
fn only_f13_and_intrusion_findings_latch_and_never_a_check_that_could_not_run() {
    use CheckId as C;
    let latching = [
        C::TorConfigHash,
        C::NetEgress,
        C::NetListeners,
        C::SecretPlacement,
        C::LoggingConfig,
        C::PlatformManifest,
        C::RunningManifest,
        C::Packages,
        C::Attestation,
        C::ConfigChecker,
        C::Intrusion,
    ];
    for host in HOSTS {
        for &check in CheckId::ALL {
            let mut want = if latching.contains(&check) {
                expected(host, check)
            } else {
                Vec::new()
            };
            want.sort();
            assert_eq!(
                held(host, check, &[fail_of(check), Outcome::OK]),
                want,
                "{host:?} {check:?}"
            );
            assert_eq!(
                held(host, check, &[Outcome::UNAVAILABLE, Outcome::OK]),
                [],
                "unavailable {host:?} {check:?}"
            );
        }
    }
}

/// The recipients of a WARN or a FAIL that did run, and of one that did not.
/// `None`: nothing leaves the host.
fn routes(check: CheckId) -> Option<(Route, Route, Route)> {
    use CheckId as C;
    use Route as R;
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
    Some(match check {
        C::QueueCapacity => return None,
        // 32 §6: keys.holder_loss and governance.* share one row.
        C::EpochRunway | C::HolderLoss | C::OperatorStatement | C::Custody => (
            R::ChannelOwnerAndOversight,
            R::ChannelOwnerAndOversight,
            R::SysAdmin,
        ),
        _ if privacy_critical => (
            R::DailyDigest,
            R::SecurityAndSysAdminNow,
            R::SecurityAndSysAdminNow,
        ),
        _ => (R::DailyDigest, R::SysAdmin, R::SysAdmin),
    })
}

#[test]
fn every_finding_reaches_the_recipients_of_32_section_6() {
    for host in HOSTS {
        for &check in CheckId::ALL {
            let route = |o| alert(check, host, o).map(|a| a.route);
            let want = routes(check);
            assert_eq!(
                route(Outcome::new(Status::Warn, Code::CheckFailed, None)),
                want.map(|r| r.0),
                "warn {check:?}"
            );
            assert_eq!(
                route(Outcome::fail(Code::CheckFailed)),
                want.map(|r| r.1),
                "fail {check:?}"
            );
            assert_eq!(
                route(Outcome::UNAVAILABLE),
                want.map(|r| r.2),
                "unavailable {check:?}"
            );
            assert_eq!(route(Outcome::OK), None, "ok {check:?}");
            // One or two failed probes are not yet an outage.
            assert_eq!(route(Outcome::fail(Code::ProbeFailed)), None, "{check:?}");
        }
    }
}
