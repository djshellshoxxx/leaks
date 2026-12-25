// SPDX-License-Identifier: AGPL-3.0-or-later
//! Wrapping of the per-set key to an offline backup public key (19 §4, 04 §17).
//!
//! Producers hold [`BackupRecipient`]s, which are public keys. The private half appears
//! only behind [`DekUnwrapper`], which the restore ceremony supplies; no producer or
//! verifier type can hold it (BAK-001, BAK-002).

use crate::error::{Error, Refusal, Result};
use crate::ids::{ChainId, SetId};
use crate::policy::KeyClass;
use candor_core::Suite;
use candor_core::hash::sha256;
use candor_core::kem::{KemPrivateKey, KemPublicKey, open_base, seal_base};
use candor_core::labels::BACKUP_OBJECT;
use candor_core::secret::ContentKey;
use candor_core::suite::{AEAD_TAG_LEN, CK_LEN, XWING_NENC};

const SUITE: Suite = Suite::CandorStd1;
const RECIPIENT_DOMAIN: &[u8] = b"candor-backup/1 recipient";
/// Length of a wrapped per-set key.
pub(crate) const WRAPPED_LEN: usize = CK_LEN + AEAD_TAG_LEN;

fn recipient_id(class: KeyClass, pk: &KemPublicKey) -> [u8; 32] {
    sha256(&[
        RECIPIENT_DOMAIN,
        &SUITE.to_be_bytes(),
        &[class as u8],
        &pk.to_bytes(),
    ])
}

fn wrap_info(class: KeyClass, recipient: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(BACKUP_OBJECT.len().saturating_add(35));
    v.extend_from_slice(BACKUP_OBJECT);
    v.extend_from_slice(&SUITE.to_be_bytes());
    v.push(class as u8);
    v.extend_from_slice(recipient);
    v
}

fn wrap_aad(chain: ChainId, set: SetId) -> [u8; 32] {
    let mut aad = [0u8; 32];
    let (a, b) = aad.split_at_mut(16);
    a.copy_from_slice(chain.as_bytes());
    b.copy_from_slice(set.as_bytes());
    aad
}

/// An offline backup public key (BK-DATA or BK-SECRETS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecipient {
    class: KeyClass,
    id: [u8; 32],
    pk: KemPublicKey,
}

impl BackupRecipient {
    /// Validate a serialized X-Wing public key.
    pub fn from_bytes(class: KeyClass, pk: &[u8]) -> Result<Self> {
        let pk = KemPublicKey::from_bytes(SUITE, pk)?;
        Ok(Self {
            class,
            id: recipient_id(class, &pk),
            pk,
        })
    }

    /// Key class.
    #[must_use]
    pub fn class(&self) -> KeyClass {
        self.class
    }

    /// Identifier written to the set header.
    #[must_use]
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    pub(crate) fn wrap(&self, chain: ChainId, set: SetId, dek: &ContentKey) -> Result<DekWrap> {
        let (enc, ct) = seal_base(
            &self.pk,
            &wrap_info(self.class, &self.id),
            &wrap_aad(chain, set),
            dek.expose(),
        )?;
        let bad = |_| Error::Crypto(candor_core::Error::Internal);
        Ok(DekWrap {
            recipient: self.id,
            enc: Box::new(enc.as_slice().try_into().map_err(bad)?),
            ct: ct.as_slice().try_into().map_err(bad)?,
        })
    }
}

/// BAK-003: BK-DATA and BK-SECRETS must be different key pairs. Installers call this when
/// they pin the two public keys.
pub fn check_key_separation(data: &BackupRecipient, secrets: &BackupRecipient) -> Result<()> {
    if data.class != KeyClass::Data || secrets.class != KeyClass::Secrets || data.pk == secrets.pk {
        return Err(Error::Policy("backup keys are not separated"));
    }
    Ok(())
}

/// A per-set key wrapped to one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DekWrap {
    pub(crate) recipient: [u8; 32],
    pub(crate) enc: Box<[u8; XWING_NENC]>,
    pub(crate) ct: [u8; WRAPPED_LEN],
}

/// What an unwrap request is for.
#[derive(Debug, Clone, Copy)]
pub struct UnwrapRequest<'a> {
    /// Key class of the set.
    pub class: KeyClass,
    /// Chain of the set.
    pub chain: ChainId,
    /// The set.
    pub set: SetId,
    /// The wrap stanza.
    pub wrap: &'a DekWrap,
}

/// Holder of a backup *private* key during a restore ceremony: reassembled from offline
/// IRK shares, or an offline HSM. No online host implements this (BAK-002).
pub trait DekUnwrapper {
    /// Id of the key held.
    fn recipient_id(&self) -> [u8; 32];
    /// Unwrap the per-set key.
    fn unwrap_dek(&self, req: &UnwrapRequest<'_>) -> Result<ContentKey>;
}

/// A backup private key in memory, for the restore host. Zeroized on drop.
#[derive(Debug)]
pub struct OfflineBackupKey {
    class: KeyClass,
    id: [u8; 32],
    sk: KemPrivateKey,
}

impl OfflineBackupKey {
    /// From the private key reassembled by the IRK ceremony.
    #[must_use]
    pub fn new(class: KeyClass, sk: KemPrivateKey) -> Self {
        Self {
            class,
            id: recipient_id(class, &sk.public_key()),
            sk,
        }
    }
}

impl DekUnwrapper for OfflineBackupKey {
    fn recipient_id(&self) -> [u8; 32] {
        self.id
    }

    fn unwrap_dek(&self, req: &UnwrapRequest<'_>) -> Result<ContentKey> {
        if req.class != self.class || req.wrap.recipient != self.id {
            return Err(Refusal::WrongKeyClass.into());
        }
        let dek = open_base(
            &self.sk,
            req.wrap.enc.as_slice(),
            &wrap_info(self.class, &self.id),
            &wrap_aad(req.chain, req.set),
            &req.wrap.ct,
        )?;
        Ok(ContentKey::from_slice(&dek)?)
    }
}
