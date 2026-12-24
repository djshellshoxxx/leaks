// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sealing and opening of slots, records and the index. All cryptography is `candor-core`'s.

use super::{KeystoreAnchor, Owner};
use crate::authenticator::{
    Authenticator, DeskKdf, Enrolment, FallbackPolicy, MAX_CREDENTIAL_LEN, SlotChallenge,
};
use crate::error::{AuthenticatorError, KeystoreError, Result};
use crate::format::{
    Container, MAX_RECORDS, MAX_SLOTS, RecordId, Records, SealedKey, Slot, encode_index,
    encode_prefix,
};
use candor_core::fill_random;
use candor_core::hash::sha256;
use candor_core::kdf::ct_eq;
use candor_core::record::{RecordAad, open_record, seal_record};
use candor_core::secret::AeadKey;
use zeroize::Zeroizing;

/// Key id of the index record. Real ids are Ed25519 public keys or SHA-256 values; neither
/// is ever all zero, and zero ids are refused on insert.
pub(super) const INDEX_KEY_ID: [u8; 32] = [0; 32];

pub(super) fn index_aad(owner: &Owner) -> RecordAad {
    key_aad(owner, INDEX_KEY_ID)
}

fn key_aad(owner: &Owner, key_id: [u8; 32]) -> RecordAad {
    RecordAad::DeskKeystore {
        user_id: owner.user_id,
        device_id: owner.device_id,
        key_id,
    }
}

pub(super) fn record_aad(owner: &Owner, id: &RecordId) -> RecordAad {
    match *id {
        RecordId::Key { key_id, .. } => key_aad(owner, key_id),
        RecordId::CaseKey { case_id, version } => RecordAad::DeskCaseKeyCache {
            user_id: owner.user_id,
            device_id: owner.device_id,
            case_id,
            version,
        },
    }
}

fn slot_aad(owner: &Owner, slot: u8) -> RecordAad {
    RecordAad::DeskKeystoreSlot {
        user_id: owner.user_id,
        device_id: owner.device_id,
        slot,
    }
}

/// A fresh random K11. It is not derived from one K10, because every slot must seal the same
/// key (SPEC-NOTES decision 2).
pub(super) fn new_k11() -> Result<AeadKey> {
    let mut b = Zeroizing::new([0u8; 32]);
    fill_random(b.as_mut())?;
    Ok(AeadKey::from_bytes(*b))
}

/// Seal one 32-byte secret.
pub(super) fn seal_secret(
    key: &AeadKey,
    version: u32,
    aad: &RecordAad,
    secret: &[u8],
) -> Result<SealedKey> {
    seal_record(key, version, aad, secret)?
        .try_into()
        .map_err(|_| KeystoreError::Integrity)
}

fn slot_key(
    owner: &Owner,
    authenticator: &mut dyn Authenticator,
    challenge: &SlotChallenge<'_>,
    kdf: &dyn DeskKdf,
) -> Result<AeadKey> {
    let k10 = authenticator.wrapping_secret(challenge)?;
    // A driver bug that returns an empty buffer must not produce a guessable key.
    if ct_eq(k10.expose(), &[0; 32]) {
        return Err(AuthenticatorError::Device.into());
    }
    Ok(kdf.slot_key(&k10, &owner.device_id)?)
}

/// Seal K11 to each enrolled authenticator, after checking the enrolment rules.
pub(super) fn seal_slots(
    owner: &Owner,
    k11: &AeadKey,
    version: u32,
    enrolment: Enrolment<'_, '_>,
    policy: FallbackPolicy,
    kdf: &dyn DeskKdf,
) -> Result<Vec<Slot>> {
    let mut slots: Vec<Slot> = Vec::new();
    let mut add = |index: u8, a: &mut dyn Authenticator, hardware: bool| -> Result<()> {
        let kind = a.kind();
        let credential = a.credential().to_vec();
        if kind.is_hardware() != hardware
            || credential.is_empty() == hardware
            || credential.len() > MAX_CREDENTIAL_LEN
            || slots.iter().any(|s| s.credential == credential)
        {
            return Err(KeystoreError::EnrolmentRule);
        }
        let mut salt = [0u8; 32];
        fill_random(&mut salt)?;
        let challenge = SlotChallenge {
            salt: &salt,
            credential: &credential,
        };
        let key = slot_key(owner, a, &challenge, kdf)?;
        let sealed_k11 = seal_secret(&key, version, &slot_aad(owner, index), k11.expose())?;
        slots.push(Slot {
            kind,
            salt,
            credential,
            sealed_k11,
        });
        Ok(())
    };
    match enrolment {
        Enrolment::Hardware(tokens) => {
            if !(2..=MAX_SLOTS).contains(&tokens.len()) {
                return Err(KeystoreError::EnrolmentRule);
            }
            for (index, t) in (0u8..).zip(tokens.iter_mut()) {
                add(index, &mut **t, true)?;
            }
        }
        Enrolment::RemainingAfterLoss(t) => add(0, t, true)?,
        Enrolment::SoftwareFallback(t) => {
            if policy != FallbackPolicy::AllowSoftwareFallback {
                return Err(KeystoreError::FallbackNotAllowed);
            }
            add(0, t, false)?;
        }
    }
    Ok(slots)
}

/// Recover K11 from one slot.
pub(super) fn open_slot(
    owner: &Owner,
    index: u8,
    slot: &Slot,
    authenticator: &mut dyn Authenticator,
    kdf: &dyn DeskKdf,
) -> Result<AeadKey> {
    let challenge = SlotChallenge {
        salt: &slot.salt,
        credential: &slot.credential,
    };
    let key = slot_key(owner, authenticator, &challenge, kdf)?;
    let k11 = open_record(&key, &slot_aad(owner, index), &slot.sealed_k11)
        .map_err(|_| KeystoreError::UnlockFailed)?;
    AeadKey::from_slice(&k11).map_err(|_| KeystoreError::UnlockFailed)
}

/// Build the container for one generation, with its authenticated index.
pub(super) fn seal_container(
    owner: &Owner,
    k11: &AeadKey,
    version: u32,
    slots: Vec<Slot>,
    records: &Records,
    generation: u64,
) -> Result<(Container, KeystoreAnchor)> {
    if records.len() > MAX_RECORDS {
        return Err(KeystoreError::Full);
    }
    let prefix = encode_prefix(version, &slots, records.len())?;
    let index = encode_index(generation, version, &prefix, records)?;
    let file = Container {
        k11_version: version,
        slots,
        entries: records.iter().map(|(_, sealed)| *sealed).collect(),
        index: seal_record(k11, version, &index_aad(owner), &index)?,
    };
    let digest = sha256(&[&file.encode()?]);
    Ok((file, KeystoreAnchor { generation, digest }))
}
