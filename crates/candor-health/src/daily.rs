// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-influenced state (rate limits, KDF queue, account cap, staging use,
//! relay backlog) leaves a host as one value per UTC day, after the day ended
//! (BE-073, ADR-038(5), ADR-046(5)). Labels are those of 20 §13.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use candor_log::codes::HealthStatus;
use candor_log::ids::{DayStamp, UtcMillis};

/// Unsent days kept.
const MAX_PENDING: usize = 30;

/// The band of one ended day. No kind, count or time of day.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DailyBand {
    /// The UTC day.
    pub day: DayStamp,
    /// Its worst value.
    pub band: HealthStatus,
}

/// Holds the worst value of the open day. There is no way to read it.
#[derive(Default)]
pub struct DailyAggregator {
    open: Option<(DayStamp, Option<HealthStatus>)>,
    /// Days that have had their band.
    released: BTreeSet<DayStamp>,
    ended: VecDeque<DailyBand>,
}

impl DailyAggregator {
    /// Nothing observed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Release the open day only when the clock moves on to the very next one.
    /// Any other move is a clock step, or a stall: nothing is released and the
    /// open value moves to the new day. No day is released twice. One day back
    /// is a small step over midnight and changes nothing.
    pub fn tick(&mut self, now: UtcMillis) {
        let today = now.day();
        let Some((day, worst)) = self.open else {
            self.open = Some((today, None));
            return;
        };
        if today == day || today.days().saturating_add(1) == day.days() {
            return;
        }
        if today.days() == day.days().saturating_add(1) && self.released.insert(day) {
            // A day nobody observed is unknown, which is not healthy.
            let band = worst.unwrap_or(HealthStatus::Degraded);
            if self.ended.len() >= MAX_PENDING {
                self.ended.pop_front();
            }
            self.ended.push_back(DailyBand { day, band });
            self.open = Some((today, None));
        } else {
            self.open = Some((today, worst));
        }
    }

    /// Count a value into the open day.
    pub fn observe(&mut self, now: UtcMillis, level: HealthStatus) {
        self.tick(now);
        if let Some((_, worst)) = &mut self.open {
            *worst = Some(worst.map_or(level, |w| w.max(level)));
        }
    }

    /// The oldest ended day not yet confirmed as sent.
    #[must_use]
    pub fn pending(&self) -> Option<DailyBand> {
        self.ended.front().copied()
    }

    /// Drop it.
    pub fn confirm(&mut self) {
        self.ended.pop_front();
    }
}

impl fmt::Debug for DailyAggregator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DailyAggregator(..)")
    }
}
