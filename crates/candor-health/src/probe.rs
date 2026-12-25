// SPDX-License-Identifier: AGPL-3.0-or-later
//! The external onion probe on H-MON (32 §5.1, OPS-004). Fetching through tor
//! is behind [`OnionFetch`]; only the verdict is here.

use std::time::Duration;

use candor_log::ids::UtcMillis;

use crate::agent::Check;
use crate::bands;
use crate::catalogue::CheckId;
use crate::outcome::{Code, Outcome};

/// Consecutive failures that make an outage (32 §5.2).
const UNREACHABLE_AFTER: u8 = 3;

/// Fetch the fixed-size health page through the monitor's own tor client.
pub trait OnionFetch {
    /// The total latency, or `None` for any failure, including a response that
    /// is not the expected one.
    fn fetch(&mut self) -> Option<Duration>;
}

/// `tor.onion_reachable`.
#[derive(Debug)]
pub struct OnionProbe<F> {
    fetch: F,
    failures: u8,
}

impl<F: OnionFetch> OnionProbe<F> {
    /// No failures yet.
    pub fn new(fetch: F) -> Self {
        Self { fetch, failures: 0 }
    }
}

impl<F: OnionFetch> Check for OnionProbe<F> {
    fn id(&self) -> CheckId {
        CheckId::TorOnionReachable
    }

    fn run(&mut self, _: UtcMillis) -> Outcome {
        if let Some(latency) = self.fetch.fetch() {
            self.failures = 0;
            return bands::latency(latency);
        }
        self.failures = self.failures.saturating_add(1);
        Outcome::fail(if self.failures < UNREACHABLE_AFTER {
            Code::ProbeFailed
        } else {
            Code::Unreachable
        })
    }
}
