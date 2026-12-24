// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test doubles. `TestKdf` is NOT the specified key derivation (that needs `candor-core`, see
//! SPEC-NOTES); it only has the right shape: deterministic, and different for each input.
// Each test binary uses a part of this module.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use candor_core::hash::sha256;
use candor_core::record::{RecordAad, open_record, seal_record};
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

pub const RECORD: usize = 79;
const SLOT: usize = 1 + 32 + 2 + 16 + RECORD;
/// First record in a file sealed to two test tokens.
pub const RECORDS_AT: usize = 12 + 2 * SLOT + 4;

/// The AADs of 04 §9.9 and §9.10, written out here so that the crate is checked against them.
pub fn key_aad(key_id: [u8; 32]) -> RecordAad {
    RecordAad::DeskKeystore {
        user_id: OWNER.user_id,
        device_id: OWNER.device_id,
        key_id,
    }
}

pub fn case_aad(case_id: [u8; 16], version: u32) -> RecordAad {
    RecordAad::DeskCaseKeyCache {
        user_id: OWNER.user_id,
        device_id: OWNER.device_id,
        case_id,
        version,
    }
}

/// Open the K11 record of slot `slot` as its token would, with `aad_slot` in the AAD.
pub fn slot_k11(file: &[u8], slot: u8, aad_slot: u8) -> candor_core::Result<Vec<u8>> {
    let s = &file[12 + usize::from(slot) * SLOT..][..SLOT];
    let k10 = sha256(&[&[slot + 1; 32], &s[1..33], &s[35..51]]);
    let slot_key = TestKdf.slot_key(&Secret32::from_bytes(k10), &OWNER.device_id)?;
    let aad = RecordAad::DeskKeystoreSlot {
        user_id: OWNER.user_id,
        device_id: OWNER.device_id,
        slot: aad_slot,
    };
    open_record(&slot_key, &aad, &s[51..]).map(|k| k.to_vec())
}

/// A file taken apart with its K11, to check records one by one and to build files that are
/// consistent except for one defect.
pub struct Opened {
    k11: AeadKey,
    file: Vec<u8>,
    pub index: Vec<u8>,
}

impl Opened {
    pub fn new(file: &[u8]) -> Self {
        let k11 = AeadKey::from_slice(&slot_k11(file, 0, 0).unwrap()).unwrap();
        let n = u32::from_be_bytes(file[RECORDS_AT - 4..RECORDS_AT].try_into().unwrap());
        let index_at = RECORDS_AT + n as usize * RECORD + 4;
        let index = open_record(&k11, &key_aad([0; 32]), &file[index_at..]).unwrap();
        Self {
            k11,
            file: file[..index_at - 4].to_vec(),
            index: index.to_vec(),
        }
    }

    pub fn open(&self, n: usize, aad: &RecordAad) -> candor_core::Result<Vec<u8>> {
        let at = RECORDS_AT + n * RECORD;
        open_record(&self.k11, aad, &self.file[at..at + RECORD]).map(|p| p.to_vec())
    }

    /// Replace record `n` and its hash in the index.
    pub fn replace(&mut self, n: usize, aad: &RecordAad, secret: &[u8; 32]) {
        let sealed = seal_record(&self.k11, 1, aad, secret).unwrap();
        let at = RECORDS_AT + n * RECORD;
        self.file[at..at + RECORD].copy_from_slice(&sealed);
        let hash_at = 49 + n * 69 + 37;
        self.index[hash_at..hash_at + 32].copy_from_slice(&sha256(&[&sealed]));
    }

    /// The file with its index sealed again.
    pub fn close(&self) -> Vec<u8> {
        let index = seal_record(&self.k11, 1, &key_aad([0; 32]), &self.index).unwrap();
        let mut b = self.file.clone();
        b.extend_from_slice(&u32::try_from(index.len()).unwrap().to_be_bytes());
        b.extend_from_slice(&index);
        b
    }
}
