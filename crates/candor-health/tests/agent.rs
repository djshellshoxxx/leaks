// SPDX-License-Identifier: AGPL-3.0-or-later
//! Agent loop: fail-closed actions, latching, push failures, daily band.
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use candor_health::{
    Action, ActionSink, Agent, AgentVersion, Bucket, Check, CheckId, Clock, Code, DailyBand,
    HealthRecord, Jitter, Outcome, PushError, SetupError, SinkError, Status, Transport, applies_to,
    decode_batch,
};
use candor_log::codes::{HealthStatus, HostRole, LoggingCheck};
use candor_log::ids::{MS_PER_DAY, UtcMillis};

#[derive(Clone, Default)]
struct TestClock(Rc<Cell<u64>>);
impl Clock for TestClock {
    fn now(&self) -> UtcMillis {
        UtcMillis(self.0.get())
    }
}

struct NoJitter;
impl Jitter for NoJitter {
    fn below(&mut self, n: u64) -> u64 {
        n / 2
    }
}

type Outcomes = Rc<RefCell<BTreeMap<CheckId, Outcome>>>;

struct Scripted(CheckId, Outcomes);
impl Check for Scripted {
    fn id(&self) -> CheckId {
        self.0
    }
    fn run(&mut self, _: UtcMillis) -> Outcome {
        self.1.borrow()[&self.0]
    }
}

#[derive(Default)]
struct Sink {
    active: Vec<Action>,
    log: Vec<(bool, Action)>,
    broken: bool,
}
impl ActionSink for Sink {
    fn apply(&mut self, a: Action) -> Result<(), SinkError> {
        if self.broken {
            return Err(SinkError);
        }
        self.log.push((true, a));
        if !self.active.contains(&a) {
            self.active.push(a);
        }
        Ok(())
    }
    fn release(&mut self, a: Action) -> Result<(), SinkError> {
        if self.broken {
            return Err(SinkError);
        }
        self.log.push((false, a));
        self.active.retain(|x| *x != a);
        Ok(())
    }
}

#[derive(Default)]
struct Net {
    sent: Vec<HealthRecord>,
    bands: Vec<DailyBand>,
    down: bool,
    /// Refuse, for good, a batch with a record of this check.
    rejects: Option<CheckId>,
    rejects_bands: bool,
    /// Refuse every batch, as for a misissued certificate role.
    rejects_all: bool,
}
impl Transport for Net {
    fn push(&mut self, body: &[u8]) -> Result<(), PushError> {
        if self.down {
            return Err(PushError::Unreachable);
        }
        let records = decode_batch(body).map_err(|_| PushError::Rejected)?;
        if self.rejects_all {
            return Err(PushError::Rejected);
        }
        if records.iter().any(|r| Some(r.check()) == self.rejects) {
            return Err(PushError::Rejected);
        }
        self.sent.extend(records);
        Ok(())
    }
    fn push_daily_band(&mut self, b: DailyBand) -> Result<(), PushError> {
        if self.down {
            return Err(PushError::Unreachable);
        }
        if self.rejects_bands {
            return Err(PushError::Rejected);
        }
        self.bands.push(b);
        Ok(())
    }
}

struct Rig {
    agent: Agent<TestClock, NoJitter>,
    clock: TestClock,
    out: Outcomes,
    sink: Sink,
    net: Net,
}

/// A healthy outcome for every check.
fn healthy(c: CheckId) -> Outcome {
    use candor_health::bands;
    match c {
        CheckId::DiskFree => bands::disk_free(9, 10),
        CheckId::ClockOffset => bands::clock_offset(std::time::Duration::ZERO),
        CheckId::QueueCapacity => bands::queue_capacity(0, 10),
        CheckId::KdSnapshotAge => bands::kd_snapshot_age(std::time::Duration::ZERO),
        CheckId::CertsExpiry => bands::cert_expiry(i64::MAX),
        CheckId::EpochRunway => bands::epoch_runway(30),
        CheckId::HolderLoss => bands::holder_loss(0),
        CheckId::RelayLag => bands::relay_missed(0),
        CheckId::OperatorStatement => bands::statement_age(0),
        CheckId::TorOnionReachable => bands::latency(std::time::Duration::ZERO),
        _ => Outcome::OK,
    }
}

fn rig(host: HostRole) -> Rig {
    let clock = TestClock::default();
    clock.0.set(20_000 * MS_PER_DAY);
    let out: Outcomes = Rc::default();
    let mut checks: Vec<Box<dyn Check>> = Vec::new();
    for &c in CheckId::ALL.iter().filter(|c| applies_to(**c, host)) {
        out.borrow_mut().insert(c, healthy(c));
        checks.push(Box::new(Scripted(c, out.clone())));
    }
    let agent = Agent::new(
        host,
        AgentVersion::new(1, 0, 0).unwrap(),
        checks,
        clock.clone(),
        NoJitter,
    )
    .unwrap();
    Rig {
        agent,
        clock,
        out,
        sink: Sink::default(),
        net: Net::default(),
    }
}

impl Rig {
    fn set(&self, c: CheckId, o: Outcome) {
        self.out.borrow_mut().insert(c, o);
    }
    fn tick(&mut self) -> candor_health::TickReport {
        self.agent.tick(&mut self.sink, &mut self.net)
    }
    /// Advance past every cadence, then tick.
    fn next_day(&mut self) -> candor_health::TickReport {
        self.clock.0.set(self.clock.0.get() + MS_PER_DAY + 120_000);
        self.tick()
    }
    fn status(&self, c: CheckId) -> Option<Status> {
        self.net
            .sent
            .iter()
            .rev()
            .find(|r| r.check() == c)
            .map(|r| r.outcome().status())
    }
}

#[test]
fn a_healthy_intake_takes_no_action_and_never_sends_the_queue_state() {
    let mut r = rig(HostRole::Intake);
    let rep = r.tick();
    assert!(r.sink.log.is_empty());
    assert_eq!(rep.unenforced, 0);
    assert!(!rep.push_failed);
    assert_eq!(rep.ran, r.out.borrow().len());
    assert_eq!(r.status(CheckId::DiskFree), Some(Status::Ok));
    assert_eq!(r.status(CheckId::QueueCapacity), None);
}

#[test]
fn an_intake_with_no_implemented_checks_is_stopped() {
    let mut agent = Agent::new(
        HostRole::Intake,
        AgentVersion::new(1, 0, 0).unwrap(),
        Vec::new(),
        TestClock::default(),
        NoJitter,
    )
    .unwrap();
    let (mut sink, mut net) = (Sink::default(), Net::default());
    agent.tick(&mut sink, &mut net);
    for a in [
        Action::StopSourceWeb,
        Action::RefuseNewEnvelopes,
        Action::RefuseNewSubmissions,
        Action::StopCryptoService,
        Action::RefuseTrustPathStart,
    ] {
        assert!(sink.active.contains(&a), "{a:?}");
    }
    // A missing intrusion check never powers the host off.
    assert!(!sink.active.contains(&Action::PowerOff));
    assert!(net.sent.iter().all(|r| r.outcome() == Outcome::UNAVAILABLE));
}

#[test]
fn privacy_critical_failures_stop_the_source_web_and_stay_latched() {
    for (check, code) in [
        (CheckId::NetEgress, Code::EgressViolation),
        (
            CheckId::LoggingConfig,
            Code::Logging(LoggingCheck::TorLogEnabled),
        ),
        (CheckId::SecretPlacement, Code::SecretViolation),
        (CheckId::TorConfigHash, Code::HashMismatch),
        (CheckId::PlatformManifest, Code::PackageExtra),
        (CheckId::RunningManifest, Code::HashMismatch),
        (CheckId::Packages, Code::HashMismatch),
        (CheckId::Attestation, Code::HashMismatch),
        (CheckId::NetListeners, Code::UnexpectedListener),
        (CheckId::ConfigChecker, Code::Exit20),
    ] {
        let mut r = rig(HostRole::Intake);
        r.tick();
        r.set(check, Outcome::new(Status::Fail, code, None));
        r.next_day();
        assert_eq!(r.sink.active, vec![Action::StopSourceWeb], "{check:?}");
        // Passing again does not restart intake by itself (34 F13).
        r.set(check, healthy(check));
        r.next_day();
        assert_eq!(r.sink.active, vec![Action::StopSourceWeb], "{check:?}");
        r.agent.clear_latch(check);
        r.tick();
        assert!(r.sink.active.is_empty(), "{check:?}");
    }
}

#[test]
fn a_latch_cannot_be_cleared_while_the_check_still_fails() {
    let mut r = rig(HostRole::Intake);
    r.set(
        CheckId::NetEgress,
        Outcome::new(Status::Fail, Code::EgressViolation, None),
    );
    r.tick();
    r.agent.clear_latch(CheckId::NetEgress);
    r.tick();
    assert_eq!(r.sink.active, vec![Action::StopSourceWeb]);
    // The refused release left the latch: passing later does not restart.
    r.set(CheckId::NetEgress, Outcome::OK);
    r.next_day();
    assert_eq!(r.sink.active, vec![Action::StopSourceWeb]);
}

#[test]
fn condition_failures_release_on_recovery() {
    use candor_health::bands;
    let mut r = rig(HostRole::Intake);
    r.set(CheckId::DiskFree, bands::disk_free(0, 10));
    r.tick();
    assert_eq!(r.sink.active, vec![Action::RefuseNewSubmissions]);
    r.set(CheckId::DiskFree, healthy(CheckId::DiskFree));
    r.next_day();
    assert!(r.sink.active.is_empty());
}

#[test]
fn an_action_two_checks_need_is_released_only_when_both_recover() {
    use candor_health::bands;
    let mut r = rig(HostRole::Intake);
    r.set(CheckId::DiskFree, bands::disk_free(0, 10));
    r.set(CheckId::QueueCapacity, bands::queue_capacity(9, 10));
    r.tick();
    r.set(CheckId::DiskFree, healthy(CheckId::DiskFree));
    r.next_day();
    assert_eq!(r.sink.active, vec![Action::RefuseNewSubmissions]);
}

#[test]
fn a_held_action_is_reasserted_on_every_tick_and_retried_when_it_fails() {
    let mut r = rig(HostRole::Intake);
    r.sink.broken = true;
    r.set(CheckId::CryptoSelftest, Outcome::UNAVAILABLE);
    assert_eq!(r.tick().unenforced, 2);
    r.sink.broken = false;
    assert_eq!(r.tick().unenforced, 0);
    assert_eq!(
        r.sink.active,
        vec![Action::StopSourceWeb, Action::StopCryptoService]
    );
    // Someone restarts the service: the next tick stops it again.
    r.sink.active.clear();
    r.tick();
    assert_eq!(r.sink.active.len(), 2);
}

#[test]
fn actions_are_taken_while_the_collector_is_unreachable() {
    let mut r = rig(HostRole::Intake);
    r.net.down = true;
    r.set(
        CheckId::SecretPlacement,
        Outcome::new(Status::Fail, Code::SecretViolation, None),
    );
    assert!(r.tick().push_failed);
    assert_eq!(r.sink.active, vec![Action::StopSourceWeb]);
}

#[test]
fn unsent_records_are_retried_and_failures_are_kept_over_ok_records() {
    let mut r = rig(HostRole::Intake);
    r.net.down = true;
    r.set(
        CheckId::NetEgress,
        Outcome::new(Status::Fail, Code::EgressViolation, None),
    );
    r.tick();
    let mut dropped = 0;
    for _ in 0..60 {
        dropped += r.next_day().dropped;
    }
    assert!(dropped > 0);
    r.net.down = false;
    for _ in 0..3 {
        r.tick();
    }
    let egress = r
        .net
        .sent
        .iter()
        .filter(|x| x.check() == CheckId::NetEgress && x.outcome().status() == Status::Fail)
        .count();
    assert_eq!(egress, 61);
}

#[test]
fn a_record_the_collector_refuses_does_not_block_the_others() {
    let mut r = rig(HostRole::Intake);
    r.net.rejects = Some(CheckId::NetEgress);
    let first = r.tick();
    assert!(first.push_failed);
    let mut dropped = first.dropped;
    let mut last = first;
    for _ in 0..30 {
        last = r.tick();
        dropped += last.dropped;
    }
    assert_eq!(dropped, 1);
    assert!(!last.push_failed);
    let mut sent: Vec<CheckId> = r.net.sent.iter().map(HealthRecord::check).collect();
    sent.sort();
    let mut want: Vec<CheckId> = r.out.borrow().keys().copied().collect();
    want.retain(|c| !matches!(c, CheckId::NetEgress | CheckId::QueueCapacity));
    assert_eq!(sent, want);
}

#[test]
fn a_refused_failure_is_kept_until_it_can_be_delivered() {
    let mut r = rig(HostRole::Intake);
    r.net.rejects_all = true;
    r.set(
        CheckId::NetEgress,
        Outcome::new(Status::Fail, Code::EgressViolation, None),
    );
    let mut dropped = r.tick().dropped;
    r.set(CheckId::NetEgress, Outcome::OK);
    // Long enough to narrow to one record and try every one of them.
    for _ in 0..100 {
        dropped += r.tick().dropped;
    }
    // Only passing results are given up.
    assert_eq!(dropped, r.out.borrow().len() as u64 - 2);
    r.net.rejects_all = false;
    for _ in 0..3 {
        r.tick();
    }
    assert_eq!(r.status(CheckId::NetEgress), Some(Status::Fail));
}

#[test]
fn a_refused_failure_does_not_block_the_others_and_is_not_discarded() {
    let mut r = rig(HostRole::Intake);
    r.net.rejects = Some(CheckId::NetEgress);
    r.set(
        CheckId::NetEgress,
        Outcome::new(Status::Fail, Code::EgressViolation, None),
    );
    let mut dropped = 0;
    for _ in 0..30 {
        dropped += r.tick().dropped;
    }
    assert_eq!(dropped, 0);
    let mut sent: Vec<CheckId> = r.net.sent.iter().map(HealthRecord::check).collect();
    sent.sort();
    let mut want: Vec<CheckId> = r.out.borrow().keys().copied().collect();
    want.retain(|c| !matches!(c, CheckId::NetEgress | CheckId::QueueCapacity));
    assert_eq!(sent, want);
    r.net.rejects = None;
    for _ in 0..3 {
        r.tick();
    }
    assert_eq!(r.status(CheckId::NetEgress), Some(Status::Fail));
}

#[test]
fn a_refused_daily_band_is_not_sent_forever() {
    let mut r = rig(HostRole::Intake);
    r.tick();
    r.net.rejects_bands = true;
    assert!(r.next_day().push_failed);
    r.net.rejects_bands = false;
    assert!(!r.tick().push_failed);
    assert!(r.net.bands.is_empty());
}

#[test]
fn an_outcome_that_does_not_belong_to_the_check_counts_as_unavailable() {
    let mut r = rig(HostRole::Intake);
    r.set(
        CheckId::TorConfigHash,
        Outcome::new(Status::Ok, Code::Ok, Some(Bucket::LatencyUnder5s)),
    );
    r.tick();
    assert_eq!(r.status(CheckId::TorConfigHash), Some(Status::Fail));
    assert_eq!(r.sink.active, vec![Action::StopSourceWeb]);
}

#[test]
fn an_intrusion_alarm_powers_off_the_intake() {
    let mut r = rig(HostRole::Intake);
    r.set(
        CheckId::Intrusion,
        Outcome::new(Status::Fail, Code::Alarm, None),
    );
    r.tick();
    assert_eq!(r.sink.active, vec![Action::PowerOff]);
}

#[test]
fn core_findings_do_not_stop_the_intake_web() {
    let mut r = rig(HostRole::Core);
    r.set(
        CheckId::PlatformManifest,
        Outcome::new(Status::Fail, Code::PackageHash, None),
    );
    r.tick();
    assert!(r.sink.active.is_empty());
    r.set(CheckId::EpochRunway, candor_health::bands::epoch_runway(0));
    r.next_day();
    assert_eq!(r.sink.active, vec![Action::CloseChannelIntake]);
}

#[test]
fn source_load_leaves_only_as_one_band_after_the_day() {
    let mut r = rig(HostRole::Intake);
    r.set(
        CheckId::QueueCapacity,
        candor_health::bands::queue_capacity(9, 10),
    );
    r.tick();
    r.agent.observe_load(HealthStatus::Degraded);
    assert!(r.net.bands.is_empty());
    let day = r.clock.now().day();
    r.next_day();
    assert_eq!(
        r.net.bands,
        vec![DailyBand {
            day,
            band: HealthStatus::Down
        }]
    );
    assert!(
        r.net
            .sent
            .iter()
            .all(|x| x.check() != CheckId::QueueCapacity)
    );
}

#[test]
fn an_idle_and_a_busy_intake_push_identical_records() {
    // OPS-002: identical except threshold states.
    let mut idle = rig(HostRole::Intake);
    let mut busy = rig(HostRole::Intake);
    busy.set(
        CheckId::QueueCapacity,
        candor_health::bands::queue_capacity(9, 10),
    );
    idle.tick();
    busy.tick();
    for _ in 0..5 {
        busy.agent.observe_load(HealthStatus::Down);
    }
    assert_eq!(idle.net.sent, busy.net.sent);
}

#[test]
fn the_monitor_sends_no_daily_band() {
    // It has no source-influenced state (BE-073).
    let mut r = rig(HostRole::Monitor);
    r.tick();
    r.agent.observe_load(HealthStatus::Down);
    r.next_day();
    r.next_day();
    assert!(r.net.bands.is_empty());
}

#[test]
fn setup_refuses_desks_duplicates_and_foreign_checks() {
    let mk = |host, checks| {
        Agent::new(
            host,
            AgentVersion::new(1, 0, 0).unwrap(),
            checks,
            TestClock::default(),
            NoJitter,
        )
        .map(|_| ())
    };
    let out: Outcomes = Rc::default();
    let c = |id| Box::new(Scripted(id, out.clone())) as Box<dyn Check>;
    assert_eq!(mk(HostRole::Desk, Vec::new()), Err(SetupError::Host));
    assert_eq!(
        mk(
            HostRole::Intake,
            vec![c(CheckId::TorDaemon), c(CheckId::TorDaemon)]
        ),
        Err(SetupError::Duplicate)
    );
    assert_eq!(
        mk(HostRole::Intake, vec![c(CheckId::RelayLag)]),
        Err(SetupError::WrongHost)
    );
}
