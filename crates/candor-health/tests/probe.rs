// SPDX-License-Identifier: AGPL-3.0-or-later
//! External onion probe logic (32 §5.1–§5.2, OPS-004).
#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::time::Duration;

use candor_health::{Bucket, Check, CheckId, Code, OnionFetch, OnionProbe, Status, allowed};
use candor_log::ids::UtcMillis;

struct Replies(VecDeque<Option<Duration>>);
impl OnionFetch for Replies {
    fn fetch(&mut self) -> Option<Duration> {
        self.0.pop_front().flatten()
    }
}

#[test]
fn unreachable_is_reported_only_after_three_consecutive_failures() {
    let ok = Some(Duration::from_secs(7));
    let mut p = OnionProbe::new(Replies(
        [None, None, ok, None, None, None, None]
            .into_iter()
            .collect(),
    ));
    assert_eq!(p.id(), CheckId::TorOnionReachable);
    let codes: Vec<Code> = (0..7)
        .map(|_| {
            let o = p.run(UtcMillis(0));
            assert!(allowed(CheckId::TorOnionReachable, o));
            if o.status() == Status::Ok {
                assert_eq!(o.bucket(), Some(Bucket::Latency5To15s));
            }
            o.code()
        })
        .collect();
    use Code::{Ok as Up, ProbeFailed as F, Unreachable as U};
    assert_eq!(codes, vec![F, F, Up, F, F, U, U]);
}
