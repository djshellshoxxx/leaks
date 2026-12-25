// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared fixtures for the integration tests.
#![allow(
    dead_code,
    missing_debug_implementations,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use candor_core::Suite;
use candor_core::kem::KemKeyPair;
use candor_log::AuditEvent;
use candor_log::ids::UtcMillis;
use candor_support::{
    AuditRejected, BundleAudit, Canaries, ConfirmRequest, Decision, Digest, OperatorConfirm,
    Recipient, RecipientKind,
};

/// 2026-10-01T12:34:56.789Z
pub const NOW: UtcMillis = UtcMillis(1_790_858_096_789);
pub const HOUR_MS: u64 = 3_600_000;

pub fn canaries() -> Canaries {
    Canaries::new(["CANARY-7f3a-planted-at-install", "canary-source-ua-91c2"]).unwrap()
}

pub fn keypair() -> KemKeyPair {
    KemKeyPair::generate(Suite::CandorStd1).unwrap()
}

pub fn recipient(kind: RecipientKind, pair: &KemKeyPair) -> Recipient {
    Recipient::new(kind, &pair.public.to_bytes()).unwrap()
}

/// Records what it was shown and answers `answer`.
pub struct Operator {
    pub answer: Decision,
    pub seen: Vec<(String, Digest, Digest)>,
}

impl Operator {
    pub fn yes() -> Self {
        Self {
            answer: Decision::Confirmed,
            seen: Vec::new(),
        }
    }
    pub fn no() -> Self {
        Self {
            answer: Decision::Declined,
            seen: Vec::new(),
        }
    }
}

impl OperatorConfirm for Operator {
    fn confirm(&mut self, r: &ConfirmRequest<'_>) -> Decision {
        self.seen
            .push((r.preview.to_owned(), r.recipient_fingerprint, r.challenge));
        self.answer
    }
}

#[derive(Default)]
pub struct Audit {
    pub events: Vec<AuditEvent>,
    pub refuse: bool,
}

impl BundleAudit for Audit {
    fn record(&mut self, event: AuditEvent) -> Result<(), AuditRejected> {
        if self.refuse {
            return Err(AuditRejected);
        }
        self.events.push(event);
        Ok(())
    }
}
