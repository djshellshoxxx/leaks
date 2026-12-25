// SPDX-License-Identifier: AGPL-3.0-or-later
//! Scheduler with injected time and jitter.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::time::Duration;

use candor_health::{Cadence, CheckId, Jitter, OsJitter, Scheduler, cadence};
use candor_log::ids::UtcMillis;

/// Always the lowest, the highest, or a value far out of range.
struct Fixed(u64);
impl Jitter for Fixed {
    fn below(&mut self, n: u64) -> u64 {
        self.0.min(n.saturating_sub(1))
    }
}

struct Hostile;
impl Jitter for Hostile {
    fn below(&mut self, _: u64) -> u64 {
        u64::MAX
    }
}

const MIN5: u64 = 300_000;
const MIN1: u64 = 60_000;
const T0: u64 = 1_000 * MIN5;

fn sched() -> Scheduler {
    Scheduler::new([(CheckId::TorDaemon, cadence(CheckId::TorDaemon))])
}

fn due_at(s: &mut Scheduler, t: u64, j: &mut dyn Jitter) -> Vec<(CheckId, UtcMillis)> {
    s.due(UtcMillis(t), j)
}

#[test]
fn base_cadence_is_5_min_plus_or_minus_60_s() {
    assert_eq!(
        cadence(CheckId::TorDaemon),
        Cadence {
            interval: Duration::from_secs(300),
            jitter: Duration::from_secs(60)
        }
    );
    assert_eq!(
        cadence(CheckId::TorOnionReachable),
        Cadence {
            interval: Duration::from_secs(900),
            jitter: Duration::from_secs(300)
        }
    );
    for &c in CheckId::ALL {
        assert!(cadence(c).jitter < cadence(c).interval, "{c:?}");
        assert!(cadence(c).interval >= Duration::from_secs(300), "{c:?}");
    }
}

#[test]
fn runs_at_start_then_within_the_jitter_window() {
    for (pick, offset) in [(0, MIN5 - MIN1), (u64::MAX, MIN5 + MIN1), (MIN1, MIN5)] {
        let mut s = sched();
        let mut j = Fixed(pick);
        assert_eq!(
            due_at(&mut s, T0, &mut j),
            vec![(CheckId::TorDaemon, UtcMillis(T0))]
        );
        assert_eq!(s.next_wakeup(), Some(UtcMillis(T0 + offset)));
        assert!(due_at(&mut s, T0 + offset - 1, &mut j).is_empty());
        assert_eq!(
            due_at(&mut s, T0 + offset, &mut j),
            vec![(CheckId::TorDaemon, UtcMillis(T0 + offset))]
        );
    }
}

#[test]
fn the_reported_time_is_the_schedule_time_not_the_run_time() {
    let mut s = sched();
    let mut j = Fixed(MIN1);
    due_at(&mut s, T0, &mut j);
    let late = due_at(&mut s, T0 + MIN5 + 7_000, &mut j);
    assert_eq!(late, vec![(CheckId::TorDaemon, UtcMillis(T0 + MIN5))]);
}

#[test]
fn a_forward_clock_jump_runs_once_without_a_burst() {
    let mut s = sched();
    let mut j = Fixed(MIN1);
    due_at(&mut s, T0, &mut j);
    let t = T0 + 1_000 * MIN5;
    assert_eq!(
        due_at(&mut s, t, &mut j),
        vec![(CheckId::TorDaemon, UtcMillis(t))]
    );
    assert!(due_at(&mut s, t, &mut j).is_empty());
}

#[test]
fn a_backwards_clock_step_does_not_stall_the_checks() {
    let mut s = sched();
    let mut j = Fixed(MIN1);
    due_at(&mut s, T0, &mut j);
    let back = T0 - 100 * MIN5;
    assert_eq!(
        due_at(&mut s, back, &mut j),
        vec![(CheckId::TorDaemon, UtcMillis(back))]
    );
}

#[test]
fn an_out_of_range_jitter_source_is_clamped() {
    let mut s = sched();
    due_at(&mut s, T0, &mut Hostile);
    assert_eq!(s.next_wakeup(), Some(UtcMillis(T0 + MIN5 + MIN1)));
    let mut s = sched();
    due_at(&mut s, u64::MAX, &mut Hostile);
}

#[test]
fn os_jitter_stays_below_the_bound() {
    let mut j = OsJitter;
    for _ in 0..1000 {
        assert!(j.below(7) < 7);
    }
    assert_eq!(j.below(0), 0);
    assert_eq!(j.below(1), 0);
}
