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

/// Take every band that is waiting.
fn drain(a: &mut DailyAggregator) -> Vec<DailyBand> {
    let mut out = Vec::new();
    while let Some(b) = a.pending() {
        out.push(b);
        a.confirm();
    }
    out
}

#[test]
fn a_forward_clock_jump_releases_nothing_and_keeps_the_value() {
    let mut a = DailyAggregator::new();
    a.observe(at(100, 0), HealthStatus::Down);
    a.tick(at(900, 0));
    assert_eq!(a.pending(), None);
    // Corrected.
    a.observe(at(100, 5), HealthStatus::Ok);
    assert_eq!(a.pending(), None);
    a.tick(at(101, 0));
    assert_eq!(drain(&mut a), [band(100, HealthStatus::Down)]);
}

#[test]
fn a_jumped_clock_that_crossed_its_own_midnight_does_not_silence_later_days() {
    let mut a = DailyAggregator::new();
    a.tick(at(20_000, 0));
    a.tick(at(20_365, 0));
    a.tick(at(20_366, 0));
    drain(&mut a);
    let mut got = Vec::new();
    for day in 20_001..20_300 {
        a.observe(at(day, 0), HealthStatus::Down);
        got.extend(drain(&mut a));
    }
    let want: Vec<DailyBand> = (20_001..20_299)
        .map(|d| band(d, HealthStatus::Down))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn a_backwards_clock_step_releases_nothing_on_the_same_day() {
    for first_release in [false, true] {
        let mut a = DailyAggregator::new();
        if first_release {
            a.tick(at(19_980, 0));
            a.tick(at(19_981, 0));
            a.tick(at(20_000, 0));
            drain(&mut a);
        }
        a.observe(at(20_000, 0), HealthStatus::Down);
        a.tick(at(19_990, 0));
        a.tick(at(20_000, 1));
        assert_eq!(a.pending(), None, "{first_release}");
        a.tick(at(20_001, 0));
        assert_eq!(drain(&mut a), [band(20_000, HealthStatus::Down)]);
    }
}

#[test]
fn no_day_is_released_twice() {
    let mut a = DailyAggregator::new();
    a.observe(at(100, 0), HealthStatus::Ok);
    // Two days ahead, over its own midnight, then corrected.
    a.observe(at(102, 0), HealthStatus::Ok);
    a.observe(at(103, 0), HealthStatus::Ok);
    assert_eq!(drain(&mut a), [band(102, HealthStatus::Ok)]);
    a.observe(at(100, 1), HealthStatus::Ok);
    a.observe(at(101, 0), HealthStatus::Ok);
    a.observe(at(102, 1), HealthStatus::Down);
    assert_eq!(
        drain(&mut a),
        [band(100, HealthStatus::Ok), band(101, HealthStatus::Ok)]
    );
    // Day 102 has a band already: its value moves on instead.
    a.tick(at(103, 1));
    assert_eq!(a.pending(), None);
    a.tick(at(104, 0));
    assert_eq!(drain(&mut a), [band(103, HealthStatus::Down)]);
}

#[test]
fn a_small_step_back_over_midnight_does_not_release_a_day_early() {
    let mut a = DailyAggregator::new();
    a.observe(at(101, 1), HealthStatus::Down);
    a.observe(at(100, MS_PER_DAY - 1), HealthStatus::Ok);
    a.observe(at(101, 2), HealthStatus::Ok);
    assert_eq!(a.pending(), None);
}
