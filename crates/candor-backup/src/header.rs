// SPDX-License-Identifier: AGPL-3.0-or-later
//! `header.bin`: suite, public list of segment hashes, wrapped per-set keys and the key
//! commitment.
//!
//! The commitment and the manifest stream reuse the CoreHeader of candor-core: its HMAC
//! commits the per-set key to the set id, the manifest length and the manifest nonce.

use crate::codec::{Reader, len_u32};
use crate::error::{Error, Result};
use crate::ids::SetId;
use crate::padding::MAX_SEGMENTS;
use crate::policy::KeyClass;
use crate::recipient::DekWrap;
use candor_core::Suite;
use candor_core::header::{CoreHeader, HEADER_LEN, HEADER_MAC_LEN, ObjectType};
use candor_core::secret::ContentKey;

const MAGIC: &[u8; 4] = b"CBK1";
/// One offline key, plus optionally the isolated restore-test key (19 §7).
const MAX_WRAPS: usize = 4;
/// Upper bound of a header object.
pub(crate) const MAX_HEADER_LEN: u64 = 32 * (MAX_SEGMENTS as u64) + 8192;

/// Decoded `header.bin`. Reveals the key class, the segment count and ciphertext hashes;
/// neither the set type nor a date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetHeader {
    pub(crate) class: KeyClass,
    pub(crate) set_id: SetId,
    /// SHA-256 of every segment object, in order.
    pub(crate) segments: Vec<[u8; 32]>,
    pub(crate) wraps: Vec<DekWrap>,
    pub(crate) manifest: CoreHeader,
    pub(crate) mac: [u8; HEADER_MAC_LEN],
}

/// The CoreHeader that describes the manifest stream of a set.
pub(crate) fn manifest_core_header(
    set_id: SetId,
    padded_plaintext_len: u64,
    payload_nonce: [u8; 16],
) -> CoreHeader {
    CoreHeader {
        object_type: ObjectType::ExportPackage,
        suite: Suite::CandorStd1,
        tenant_id: [0; 16],
        channel_id: [0; 16],
        epoch_id: 0,
        slot_block_hash: [0; 32],
        object_id: *set_id.as_bytes(),
        // Zero: the header must not date the set.
        day_stamp: 0,
        padded_plaintext_len,
        payload_nonce,
    }
}

impl SetHeader {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if self.wraps.is_empty() || self.wraps.len() > MAX_WRAPS {
            return Err(Error::Limit("recipients"));
        }
        let mut v = Vec::with_capacity(self.segments.len().saturating_mul(32).saturating_add(8192));
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&Suite::CandorStd1.to_be_bytes());
        v.push(self.class as u8);
        v.push(u8::try_from(self.wraps.len()).map_err(|_| Error::Limit("recipients"))?);
        v.extend_from_slice(self.set_id.as_bytes());
        v.extend_from_slice(&len_u32(self.segments.len())?.to_be_bytes());
        for h in &self.segments {
            v.extend_from_slice(h);
        }
        for w in &self.wraps {
            v.extend_from_slice(&w.recipient);
            v.extend_from_slice(w.enc.as_slice());
            v.extend_from_slice(&w.ct);
        }
        v.extend_from_slice(&self.manifest.encode()?);
        v.extend_from_slice(&self.mac);
        Ok(v)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if &r.array::<4>()? != MAGIC {
            return Err(Error::Malformed("header magic"));
        }
        Suite::from_id_supported(r.u16()?)?;
        let class = match r.u8()? {
            1 => KeyClass::Data,
            2 => KeyClass::Secrets,
            _ => return Err(Error::Malformed("key class")),
        };
        let n_wraps = usize::from(r.u8()?);
        if n_wraps == 0 || n_wraps > MAX_WRAPS {
            return Err(Error::Malformed("recipients"));
        }
        let set_id = SetId::from_bytes(r.array()?);
        let n = r.u32()?;
        if n == 0 || n > MAX_SEGMENTS {
            return Err(Error::Malformed("segment count"));
        }
        let segments = r.hashes(crate::codec::to_usize(n.into())?)?;
        let mut wraps = Vec::with_capacity(n_wraps);
        for _ in 0..n_wraps {
            wraps.push(DekWrap {
                recipient: r.array()?,
                enc: Box::new(r.array()?),
                ct: r.array()?,
            });
        }
        let manifest = CoreHeader::decode(r.take(HEADER_LEN)?)?;
        let mac = r.array()?;
        r.finish()?;
        let expected = manifest_core_header(
            set_id,
            manifest.padded_plaintext_len,
            manifest.payload_nonce,
        );
        if manifest != expected {
            return Err(Error::Malformed("manifest header"));
        }
        Ok(Self {
            class,
            set_id,
            segments,
            wraps,
            manifest,
            mac,
        })
    }

    /// Key commitment: the unwrapped key is the one this header was made with.
    pub(crate) fn verify_commitment(&self, dek: &ContentKey) -> Result<()> {
        Ok(self.manifest.verify_header_mac(dek, &self.mac)?)
    }
}
