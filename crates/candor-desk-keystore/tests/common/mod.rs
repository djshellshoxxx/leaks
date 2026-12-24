// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test doubles. `TestKdf` is NOT the specified key derivation (that needs `candor-core`, see
//! SPEC-NOTES); it only has the right shape: deterministic, and different for each input.
#![allow(dead_code, clippy::unwrap_used)] // each test binary uses a part of this module

use candor_core::hash::sha256;
use candor_core::secret::{AeadKey, Secret32};
use candor_desk_keystore::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct TestKdf;

impl DeskKdf for TestKdf {
    fn slot_key(&self, k10: &Secret32, device_id: &[u8; 16]) -> candor_core::Result<AeadKey> {
        Ok(AeadKey::from_bytes(sha256(&[
            b"test slot",
            k10.expose(),
            device_id,
        ])))
    }

    fn stretch_passphrase(&self, p: &str, salt: &[u8; 32]) -> candor_core::Result<Secret32> {
        Ok(Secret32::from_bytes(sha256(&[
            b"test stretch",
            salt,
            p.as_bytes(),
        ])))
    }
}

/// A fake token. `during` runs while the "user touches the token".
pub struct Token {
    pub kind: AuthenticatorKind,
    pub credential: Vec<u8>,
    pub secret: [u8; 32],
    pub fail: Option<AuthenticatorError>,
    pub zero_output: bool,
    pub during: Option<Box<dyn Fn()>>,
}

impl Token {
    pub fn new(n: u8) -> Self {
        Self {
            kind: AuthenticatorKind::Fido2Prf,
            credential: vec![n; 16],
            secret: [n; 32],
            fail: None,
            zero_output: false,
            during: None,
        }
    }
}

impl Authenticator for Token {
    fn kind(&self) -> AuthenticatorKind {
        self.kind
    }
    fn credential(&self) -> &[u8] {
        &self.credential
    }
    fn wrapping_secret(
        &mut self,
        c: &SlotChallenge<'_>,
    ) -> core::result::Result<Secret32, AuthenticatorError> {
        if let Some(f) = &self.during {
            f();
        }
        if let Some(e) = self.fail {
            return Err(e);
        }
        if self.zero_output {
            return Ok(Secret32::from_bytes([0; 32]));
        }
        Ok(Secret32::from_bytes(sha256(&[
            &self.secret,
            c.salt,
            c.credential,
        ])))
    }
}

/// Manual clock; `u64::MAX` means failure.
#[derive(Clone, Default)]
pub struct Clock(pub Arc<AtomicU64>);

impl Clock {
    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for Clock {
    fn now_ms(&self) -> Option<u64> {
        Some(self.0.load(Ordering::SeqCst)).filter(|t| *t != u64::MAX)
    }
}

#[derive(Clone, Default)]
pub struct Listener(pub Arc<Mutex<Vec<LockReason>>>);

impl LockListener for Listener {
    fn on_lock(&mut self, reason: LockReason) {
        self.0.lock().unwrap().push(reason);
    }
}

impl Listener {
    pub fn seen(&self) -> Vec<LockReason> {
        self.0.lock().unwrap().clone()
    }
}

pub const OWNER: Owner = Owner {
    user_id: [0x11; 16],
    device_id: [0x22; 16],
};

pub fn config(clock: &Clock) -> KeystoreConfig {
    KeystoreConfig {
        fallback: FallbackPolicy::HardwareOnly,
        idle: IdleTimeout::default(),
        clock: Box::new(clock.clone()),
    }
}

pub fn ce_config(clock: &Clock) -> KeystoreConfig {
    KeystoreConfig {
        fallback: FallbackPolicy::AllowSoftwareFallback,
        ..config(clock)
    }
}

/// A keystore sealed to tokens 1 (slot 0) and 2 (slot 1), unlocked, at time 1000.
pub fn hardware_keystore(clock: &Clock) -> DeskKeystore {
    clock.set(1000);
    DeskKeystore::create(
        OWNER,
        config(clock),
        Enrolment::Hardware(&mut [&mut Token::new(1), &mut Token::new(2)]),
        &TestKdf,
        DeviceCustody::IndependentAttested,
    )
    .unwrap()
}

pub fn load(clock: &Clock, bytes: &[u8]) -> DeskKeystore {
    DeskKeystore::load(OWNER, config(clock), bytes).unwrap()
}

/// Unlock slot 0 with token 1.
pub fn unlock(ks: &mut DeskKeystore) -> Result<UnlockReport> {
    ks.unlock(0, &mut Token::new(1), &TestKdf, UnlockContext::default())
}

pub struct ErasureLog(pub Vec<[u8; 16]>);

impl VerifiedErasureLog for ErasureLog {
    fn erased_cases(&self) -> &[[u8; 16]] {
        &self.0
    }
}
