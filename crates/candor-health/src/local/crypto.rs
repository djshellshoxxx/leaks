// SPDX-License-Identifier: AGPL-3.0-or-later
//! `crypto.selftest`: the start-up KATs and RNG health check of `candor-core`.
//! This tests the copy linked into the agent; services run their own at start.

use candor_log::ids::UtcMillis;

use crate::agent::Check;
use crate::catalogue::CheckId;
use crate::outcome::{Code, Outcome};

/// `crypto.selftest`.
#[derive(Clone, Copy, Debug)]
pub struct CryptoSelftest;

impl Check for CryptoSelftest {
    fn id(&self) -> CheckId {
        CheckId::CryptoSelftest
    }

    fn run(&mut self, _: UtcMillis) -> Outcome {
        match candor_core::selftest::self_test() {
            Ok(()) => Outcome::OK,
            Err(_) => Outcome::fail(Code::CheckFailed),
        }
    }
}
