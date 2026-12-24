// SPDX-License-Identifier: AGPL-3.0-or-later
//! The member's private keys: K08, K09, Member Epoch Keys and Channel Identity Keys.
//!
//! A key is generated or imported here and used through a closure. There is no export
//! function (KEY-013).

use super::sealing::INDEX_KEY_ID;
use super::{DeskKeystore, KeystoreAnchor};
use crate::custody::{ChannelClass, CustodyException, IntakeDecision};
use crate::error::{KeystoreError, Result};
use crate::format::{KeyRole, RecordId};
use candor_core::Suite;
use candor_core::fill_random;
use candor_core::hash::{KeyKind, key_id};
use candor_core::kem::{KemKeyPair, KemPrivateKey, KemPublicKey};
use candor_core::secret::Secret32;
use candor_core::sig::SigningKey;
use zeroize::Zeroizing;

const SUITE: Suite = Suite::CandorStd1;

fn kem_kind(role: KeyRole) -> Option<KeyKind> {
    match role {
        KeyRole::Encryption => Some(KeyKind::UserEnc),
        KeyRole::MemberEpoch => Some(KeyKind::Mek),
        KeyRole::Identity | KeyRole::ChannelIdentity => None,
    }
}

/// Id of a KEM key: `key_id` of 04 §13.2.
fn kem_id(kind: KeyKind, public: &KemPublicKey) -> [u8; 32] {
    key_id(SUITE, kind, &public.to_bytes())
}

impl DeskKeystore {
    /// Generate the User Identity Key K08. Returns its public key, which is also its id
    /// (SPEC-NOTES decision 3).
    pub fn generate_identity_key(&mut self) -> Result<[u8; 32]> {
        self.live()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_random(seed.as_mut())?;
        self.import_signing_key(KeyRole::Identity, &Secret32::from_bytes(*seed))
    }

    /// Generate the User Encryption Key K09.
    pub fn generate_encryption_key(&mut self) -> Result<KemPublicKey> {
        self.live()?;
        let pair = KemKeyPair::generate(SUITE)?;
        self.import_encryption_key(&pair.private)?;
        Ok(pair.public)
    }

    /// Generate a Member Epoch Key for a channel, if device custody permits (ADR-043).
    pub fn generate_member_epoch_key(
        &mut self,
        channel: ChannelClass,
        exception: CustodyException,
    ) -> Result<KemPublicKey> {
        self.live()?;
        let pair = KemKeyPair::generate(SUITE)?;
        self.import_member_epoch_key(&pair.private, channel, exception)?;
        Ok(pair.public)
    }

    /// Store an Ed25519 key received by device link (K08) or a Channel Identity Key (K03).
    /// Returns the public key.
    pub fn import_signing_key(&mut self, role: KeyRole, seed: &Secret32) -> Result<[u8; 32]> {
        if kem_kind(role).is_some() {
            return Err(KeystoreError::Crypto(candor_core::Error::InvalidKey));
        }
        let public = SigningKey::from_seed(seed.expose()).verifying_key_bytes();
        self.store_key(role, public, seed.expose())?;
        Ok(public)
    }

    /// Store a User Encryption Key received by device link.
    pub fn import_encryption_key(&mut self, key: &KemPrivateKey) -> Result<KeystoreAnchor> {
        self.store_kem(KeyRole::Encryption, KeyKind::UserEnc, key)
    }

    /// Store a Member Epoch Key received by device link; the custody rule applies here too.
    pub fn import_member_epoch_key(
        &mut self,
        key: &KemPrivateKey,
        channel: ChannelClass,
        exception: CustodyException,
    ) -> Result<KeystoreAnchor> {
        if self.live()?.custody.intake(channel, exception) == IntakeDecision::Blocked {
            return Err(KeystoreError::CustodyBlocked);
        }
        self.store_kem(KeyRole::MemberEpoch, KeyKind::Mek, key)
    }

    fn store_kem(
        &mut self,
        role: KeyRole,
        kind: KeyKind,
        key: &KemPrivateKey,
    ) -> Result<KeystoreAnchor> {
        let secret = Secret32::from_slice(&key.to_bytes())?;
        self.store_key(role, kem_id(kind, &key.public_key()), secret.expose())
    }

    fn store_key(
        &mut self,
        role: KeyRole,
        key_id: [u8; 32],
        secret: &[u8; 32],
    ) -> Result<KeystoreAnchor> {
        if key_id == INDEX_KEY_ID {
            return Err(KeystoreError::Crypto(candor_core::Error::InvalidKey));
        }
        self.insert(core::iter::once((RecordId::Key { role, key_id }, secret)))
    }

    /// Ids of the stored keys with this role.
    pub fn key_ids(&mut self, role: KeyRole) -> Result<Vec<[u8; 32]>> {
        let keys = self.live()?.records.ids();
        Ok(keys
            .filter_map(|id| match id {
                RecordId::Key { role: r, key_id } if *r == role => Some(*key_id),
                _ => None,
            })
            .collect())
    }

    /// Use an Ed25519 key. The result is discarded if a lock arrives meanwhile.
    pub fn with_signing_key<R>(
        &mut self,
        role: KeyRole,
        key_id: &[u8; 32],
        f: impl FnOnce(&SigningKey) -> R,
    ) -> Result<R> {
        let id = RecordId::Key {
            role,
            key_id: *key_id,
        };
        if kem_kind(role).is_some() {
            return Err(KeystoreError::NotFound);
        }
        self.with_secret(&id, |secret| {
            let seed = Secret32::from_slice(secret)?;
            let key = SigningKey::from_seed(seed.expose());
            if key.verifying_key_bytes() != *key_id {
                return Err(KeystoreError::Integrity);
            }
            Ok(f(&key))
        })
    }

    /// Use an X-Wing key. The result is discarded if a lock arrives meanwhile.
    pub fn with_kem_key<R>(
        &mut self,
        role: KeyRole,
        key_id: &[u8; 32],
        f: impl FnOnce(&KemPrivateKey) -> R,
    ) -> Result<R> {
        let kind = kem_kind(role).ok_or(KeystoreError::NotFound)?;
        let id = RecordId::Key {
            role,
            key_id: *key_id,
        };
        self.with_secret(&id, |secret| {
            let key = KemPrivateKey::from_bytes(SUITE, secret)?;
            if kem_id(kind, &key.public_key()) != *key_id {
                return Err(KeystoreError::Integrity);
            }
            Ok(f(&key))
        })
    }

    /// Delete a key, such as a retired Member Epoch Key. The caller decides that retirement is
    /// due (04 §9.5). Older copies of the file still contain the key.
    pub fn remove_key(&mut self, role: KeyRole, key_id: &[u8; 32]) -> Result<()> {
        let id = RecordId::Key {
            role,
            key_id: *key_id,
        };
        match self.remove_where(|r| *r == id)? {
            0 => Err(KeystoreError::NotFound),
            _ => Ok(()),
        }
    }
}
