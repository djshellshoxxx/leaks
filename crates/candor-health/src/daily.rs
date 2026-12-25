// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-influenced state (rate limits, KDF queue, account cap, staging use,
//! relay backlog) leaves a host as one value per UTC day, after the day ended
//! (BE-073, ADR-038(5), ADR-046(5)). Labels are those of 20 §13.

use std::collections::VecDeque;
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
    ended: VecDeque<DailyBand>,
}

impl DailyAggregator {
    /// Nothing observed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Close the open day if `now` is past it. A clock that moves backwards
    /// never reopens a day.
    pub fn tick(&mut self, now: UtcMillis) {
        let today = now.day();
        match self.open {
            None => self.open = Some((today, None)),
            Some((day, worst)) if today > day => {
                // A day nobody observed is unknown, which is not healthy.
                let band = worst.unwrap_or(HealthStatus::Degraded);
                if self.ended.len() >= MAX_PENDING {
                    self.ended.pop_front();
                }
                self.ended.push_back(DailyBand { day, band });
                self.open = Some((today, None));
            }
            Some(_) => {}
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
