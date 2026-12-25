// SPDX-License-Identifier: AGPL-3.0-or-later
//! One host's agent: run what is due, act first, then push.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use candor_log::codes::{HealthStatus, HostRole};
use candor_log::ids::UtcMillis;

use crate::catalogue::{CheckId, applies_to, cadence};
use crate::collector::MAX_BATCH;
use crate::daily::{DailyAggregator, DailyBand};
use crate::outcome::{Outcome, Status, allowed};
use crate::policy::{Action, FailClosed};
use crate::record::{AgentVersion, HealthRecord, encode_batch};
use crate::schedule::{Clock, Jitter, Scheduler};

/// Unsent records kept while the collector is unreachable.
const MAX_QUEUE: usize = 1000;

/// A check. It can only answer with closed values.
pub trait Check {
    /// Which catalogue entry it implements.
    fn id(&self) -> CheckId;
    /// Run it. Anything that prevents an answer is [`Outcome::UNAVAILABLE`].
    fn run(&mut self, now: UtcMillis) -> Outcome;
}

/// The action could not be carried out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SinkError;

/// Carries out fail-closed actions. Both calls must be safe to repeat.
pub trait ActionSink {
    /// Put the action in force.
    ///
    /// # Errors
    /// [`SinkError`]; it is tried again on the next tick.
    fn apply(&mut self, action: Action) -> Result<(), SinkError>;
    /// Lift it.
    ///
    /// # Errors
    /// [`SinkError`]; it is tried again on the next tick.
    fn release(&mut self, action: Action) -> Result<(), SinkError>;
}

/// The push did not arrive.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PushError;

/// The path to the collector: mTLS over the monitoring interface (flow F4).
/// Not implemented in this crate.
pub trait Transport {
    /// Send an event batch.
    ///
    /// # Errors
    /// [`PushError`]; the records are kept.
    fn push(&mut self, body: &[u8]) -> Result<(), PushError>;
    /// Send the band of an ended day. The specs fix no wire form for it.
    ///
    /// # Errors
    /// [`PushError`]; the band is kept.
    fn push_daily_band(&mut self, band: DailyBand) -> Result<(), PushError>;
}

/// Why an agent cannot be built.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SetupError {
    /// Desks do not run the agent.
    Host,
    /// Two implementations of one check.
    Duplicate,
    /// A check that does not run on this host.
    WrongHost,
}

/// What a tick did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TickReport {
    /// Checks run.
    pub ran: usize,
    /// Actions that could not be applied or released.
    pub unenforced: usize,
    /// A push failed.
    pub push_failed: bool,
    /// Unsent records discarded because the queue was full.
    pub dropped: u64,
}

/// The agent of one host.
pub struct Agent<C, J> {
    host: HostRole,
    version: AgentVersion,
    clock: C,
    jitter: J,
    scheduler: Scheduler,
    checks: BTreeMap<CheckId, Box<dyn Check>>,
    policy: FailClosed,
    daily: DailyAggregator,
    queue: VecDeque<HealthRecord>,
}

impl<C, J> std::fmt::Debug for Agent<C, J> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl<C: Clock, J: Jitter> Agent<C, J> {
    /// Every catalogue check of the host is scheduled. One without an
    /// implementation reports [`Outcome::UNAVAILABLE`], so a gap fails closed.
    ///
    /// # Errors
    /// [`SetupError`].
    pub fn new(
        host: HostRole,
        version: AgentVersion,
        checks: Vec<Box<dyn Check>>,
        clock: C,
        jitter: J,
    ) -> Result<Self, SetupError> {
        if host == HostRole::Desk {
            return Err(SetupError::Host);
        }
        let mut seen = BTreeSet::new();
        let mut map = BTreeMap::new();
        for c in checks {
            let id = c.id();
            if !applies_to(id, host) {
                return Err(SetupError::WrongHost);
            }
            if !seen.insert(id) {
                return Err(SetupError::Duplicate);
            }
            map.insert(id, c);
        }
        let scheduler = Scheduler::new(
            CheckId::ALL
                .iter()
                .filter(|c| applies_to(**c, host))
                .map(|&c| (c, cadence(c))),
        );
        Ok(Self {
            host,
            version,
            clock,
            jitter,
            scheduler,
            checks: map,
            policy: FailClosed::default(),
            daily: DailyAggregator::new(),
            queue: VecDeque::new(),
        })
    }

    /// Feed a source-influenced state. It leaves only as the daily band.
    pub fn observe_load(&mut self, level: HealthStatus) {
        self.daily.observe(self.clock.now(), level);
    }

    /// Operator release of a latched finding, after incident response.
    pub fn clear_latch(&mut self, check: CheckId) {
        self.policy.clear_latch(check);
    }

    /// When to call [`Agent::tick`] next.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<UtcMillis> {
        self.scheduler.next_wakeup()
    }

    /// Run what is due. Actions come before any network traffic.
    pub fn tick(&mut self, sink: &mut dyn ActionSink, transport: &mut dyn Transport) -> TickReport {
        let now = self.clock.now();
        self.daily.tick(now);
        let mut report = TickReport::default();
        for (id, sched) in self.scheduler.due(now, &mut self.jitter) {
            let got = self
                .checks
                .get_mut(&id)
                .map_or(Outcome::UNAVAILABLE, |c| c.run(now));
            let outcome = if allowed(id, got) {
                got
            } else {
                Outcome::UNAVAILABLE
            };
            report.ran = report.ran.saturating_add(1);
            self.policy.observe(id, self.host, outcome);
            if id == CheckId::QueueCapacity {
                self.daily.observe(now, queue_level(outcome));
            }
            // Local-only results are refused here and go nowhere else.
            if let Ok(r) = HealthRecord::new(id, self.host, outcome, sched, self.version) {
                report.dropped = report.dropped.saturating_add(self.enqueue(r));
            }
        }
        report.unenforced = self.policy.enforce(sink);
        report.push_failed = !self.flush(transport);
        report
    }

    /// Returns the number of records discarded: the oldest pass first.
    fn enqueue(&mut self, r: HealthRecord) -> u64 {
        let mut dropped = 0;
        if self.queue.len() >= MAX_QUEUE {
            let victim = self
                .queue
                .iter()
                .position(|q| q.outcome().status() == Status::Ok)
                .unwrap_or(0);
            self.queue.remove(victim);
            dropped = 1;
        }
        self.queue.push_back(r);
        dropped
    }

    /// One batch per tick, well inside the collector's rate limit.
    fn flush(&mut self, transport: &mut dyn Transport) -> bool {
        let mut ok = true;
        let n = self.queue.len().min(MAX_BATCH);
        if n > 0 {
            let batch: Vec<HealthRecord> = self.queue.iter().take(n).copied().collect();
            if transport.push(&encode_batch(&batch)).is_ok() {
                self.queue.drain(..n);
            } else {
                ok = false;
            }
        }
        // The monitor has no source-influenced state.
        if self.host != HostRole::Monitor
            && let Some(band) = self.daily.pending()
        {
            if transport.push_daily_band(band).is_ok() {
                self.daily.confirm();
            } else {
                ok = false;
            }
        }
        ok
    }
}

fn queue_level(o: Outcome) -> HealthStatus {
    match o.status() {
        Status::Ok => HealthStatus::Ok,
        // Unknown is not an outage.
        Status::Fail if o != Outcome::UNAVAILABLE => HealthStatus::Down,
        Status::Warn | Status::Fail => HealthStatus::Degraded,
    }
}
