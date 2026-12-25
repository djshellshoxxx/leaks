// SPDX-License-Identifier: AGPL-3.0-or-later
//! When checks run. Time and randomness come from the caller.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use candor_log::ids::UtcMillis;

use crate::catalogue::{Cadence, CheckId};

/// Wall clock.
pub trait Clock {
    /// Now, UTC.
    fn now(&self) -> UtcMillis;
}

/// The host clock. A time before 1970 reads as 1970.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcMillis {
        UtcMillis(millis(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        ))
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Source of jitter.
pub trait Jitter {
    /// A value in `0..n`; 0 when `n` is 0.
    fn below(&mut self, n: u64) -> u64;
}

/// Operating-system randomness. If it fails the result is 0, which makes the
/// next run earlier, not later.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsJitter;

impl Jitter for OsJitter {
    fn below(&mut self, n: u64) -> u64 {
        let mut b = [0u8; 8];
        if getrandom::fill(&mut b).is_err() {
            return 0;
        }
        // Modulo bias is irrelevant for scheduling.
        u64::from_le_bytes(b).checked_rem(n).unwrap_or(0)
    }
}

#[derive(Debug)]
struct Entry {
    check: CheckId,
    cadence: Cadence,
    /// `None` until the first run, which is immediate.
    next: Option<u64>,
}

/// Next-run bookkeeping for a set of checks.
#[derive(Debug)]
pub struct Scheduler(Vec<Entry>);

impl Scheduler {
    /// Every check is due on the first call of [`Scheduler::due`].
    #[must_use]
    pub fn new(checks: impl IntoIterator<Item = (CheckId, Cadence)>) -> Self {
        Self(
            checks
                .into_iter()
                .map(|(check, cadence)| Entry {
                    check,
                    cadence,
                    next: None,
                })
                .collect(),
        )
    }

    /// The checks to run now, each with its schedule time. A missed schedule
    /// runs once. A clock that moved back far enough to postpone a check past
    /// its longest interval makes it run now.
    pub fn due(&mut self, now: UtcMillis, jitter: &mut dyn Jitter) -> Vec<(CheckId, UtcMillis)> {
        let mut out = Vec::new();
        for e in &mut self.0 {
            let interval = millis(e.cadence.interval);
            let j = millis(e.cadence.jitter).min(interval);
            let planned = match e.next {
                None => now.0,
                Some(next) if next > now.0 => {
                    if next.saturating_sub(now.0) <= interval.saturating_add(j) {
                        continue;
                    }
                    now.0
                }
                // After a stall the old time says nothing; report the current one.
                Some(next) if now.0.saturating_sub(next) > interval => now.0,
                Some(next) => next,
            };
            let span = j.saturating_mul(2);
            let offset = jitter.below(span.saturating_add(1)).min(span);
            e.next = Some(
                now.0
                    .saturating_add(interval.saturating_sub(j))
                    .saturating_add(offset),
            );
            out.push((e.check, UtcMillis(planned)));
        }
        out
    }

    /// Earliest next run, for the caller's sleep.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<UtcMillis> {
        self.0.iter().filter_map(|e| e.next).min().map(UtcMillis)
    }
}
