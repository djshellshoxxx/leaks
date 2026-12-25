// SPDX-License-Identifier: AGPL-3.0-or-later
//! Daily health band (BE-073, TEL-018, 20 §13): one value per UTC day, only
//! after the day ended.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use candor_health::{DailyAggregator, DailyBand};
use candor_log::codes::HealthStatus;
use candor_log::ids::{MS_PER_DAY, UtcMillis};

fn at(day: u64, ms: u64) -> UtcMillis {
    UtcMillis(day * MS_PER_DAY + ms)
}

fn band(day: u64, band: HealthStatus) -> DailyBand {
    DailyBand {
        day: at(day, 0).day(),
        band,
    }
}

#[test]
fn nothing_is_released_during_the_day() {
    let mut a = DailyAggregator::new();
    a.observe(at(10, 0), HealthStatus::Down);
    a.tick(at(10, MS_PER_DAY - 1));
    assert_eq!(a.pending(), None);
}

#[test]
fn the_worst_value_of_the_day_is_released_once_after_it() {
    let mut a = DailyAggregator::new();
    a.observe(at(10, 1), HealthStatus::Ok);
    a.observe(at(10, 2), HealthStatus::Down);
    a.observe(at(10, 3), HealthStatus::Degraded);
    a.tick(at(11, 0));
    assert_eq!(a.pending(), Some(band(10, HealthStatus::Down)));
    a.confirm();
    assert_eq!(a.pending(), None);
}

#[test]
fn a_day_without_observations_is_not_reported_as_healthy() {
    let mut a = DailyAggregator::new();
    a.tick(at(10, 0));
    a.tick(at(11, 0));
    assert_eq!(a.pending(), Some(band(10, HealthStatus::Degraded)));
}

#[test]
fn a_released_day_is_never_reopened_by_a_backwards_clock() {
    let mut a = DailyAggregator::new();
    a.observe(at(10, 0), HealthStatus::Ok);
    a.observe(at(11, 0), HealthStatus::Ok);
    a.observe(at(10, 5), HealthStatus::Down);
    a.tick(at(12, 0));
    assert_eq!(a.pending(), Some(band(10, HealthStatus::Ok)));
    a.confirm();
    // The late observation counted for the day that was open, not for day 10.
    assert_eq!(a.pending(), Some(band(11, HealthStatus::Down)));
    a.confirm();
    assert_eq!(a.pending(), None);
}

#[test]
fn unsent_bands_are_bounded() {
    let mut a = DailyAggregator::new();
    for day in 0..1000 {
        a.observe(at(day, 0), HealthStatus::Ok);
    }
    let mut n = 0;
    while a.pending().is_some() {
        a.confirm();
        n += 1;
    }
    assert_eq!(n, 30);
}

#[test]
fn debug_output_does_not_show_the_open_day() {
    let mut quiet = DailyAggregator::new();
    quiet.observe(at(10, 0), HealthStatus::Ok);
    let mut busy = DailyAggregator::new();
    busy.observe(at(10, 0), HealthStatus::Down);
    assert_eq!(format!("{quiet:?}"), format!("{busy:?}"));
}
