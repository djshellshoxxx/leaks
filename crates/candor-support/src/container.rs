// SPDX-License-Identifier: AGPL-3.0-or-later
//! The bundle file: `"CNDRSB01" ‖ u32be stanza_len ‖ WrapStanza ‖ SealedObject`.
//!
//! The object is an `EXPORT_PACKAGE` (CRYPTO-051) with a fresh content key,
//! zero tenant and channel ids, and padded to a file bucket. The content key
//! is wrapped with HPKE base mode to the recipient. Base mode does not
//! authenticate the sender.

use candor_core::Suite;
use candor_core::hash::sha256;
use candor_core::header::ObjectType;
use candor_core::kem::{KemPrivateKey, KemPublicKey};
use candor_core::object::{self, SealRequest};
use candor_core::padding;
use candor_core::stanza::{HpkeWrapContext, WrapStanza};
use zeroize::Zeroizing;

use crate::builder::MAX_TEXT_LEN;
use crate::error::{Error, Result};
use crate::pseudonym::Digest;

const MAGIC: &[u8; 8] = b"CNDRSB01";
/// An X-Wing HPKE_BASE stanza of a 32-byte key is about 1.3 KiB.
const MAX_STANZA_LEN: usize = 4096;
/// First file bucket at or above [`MAX_TEXT_LEN`] is below this.
const MAX_PADDED_LEN: u64 = 16 * 1024 * 1024;
/// Separates support bundles from connector exports under the same HPKE label.
const WRAP_ID: [u8; 16] = *b"candor-support\0\0";

fn wrap_context() -> HpkeWrapContext {
    HpkeWrapContext::Connector {
        tenant_id: [0; 16],
        connector_id: WRAP_ID,
    }
}

pub(crate) fn seal(
    text: &str,
    pk: &KemPublicKey,
    fingerprint: Digest,
    day: u32,
) -> Result<Vec<u8>> {
    // Inner framing: u32be length ‖ UTF-8 text ‖ zero padding.
    let len = u32::try_from(text.len()).map_err(|_| Error::TooLarge)?;
    let mut content = Zeroizing::new(Vec::with_capacity(text.len().saturating_add(4)));
    content.extend_from_slice(&len.to_be_bytes());
    content.extend_from_slice(text.as_bytes());
    let padded = padding::pad(ObjectType::ExportPackage, &content)?;
    let request = SealRequest {
        suite: Suite::CandorStd1,
        object_type: ObjectType::ExportPackage,
        tenant_id: [0; 16],
        channel_id: [0; 16],
        epoch_id: 0,
        day_stamp: day,
        recipients: None,
        padded_len: u64::try_from(padded.len()).map_err(|_| Error::TooLarge)?,
    };
    let (ck, sealed) = object::seal_bytes(&request, &padded)?;
    let stanza = WrapStanza::seal_hpke_ck(
        Suite::CandorStd1,
        pk,
        fingerprint.0,
        sealed.object_hash,
        &wrap_context(),
        &ck,
    )?
    .encode()?;
    let stanza_len = u32::try_from(stanza.len()).map_err(|_| Error::TooLarge)?;
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&stanza_len.to_be_bytes());
    out.extend_from_slice(&stanza);
    out.extend_from_slice(&sealed.bytes);
    Ok(out)
}

fn take_u32(bytes: &[u8]) -> Result<(usize, &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<4>().ok_or(Error::Malformed)?;
    let n = usize::try_from(u32::from_be_bytes(*head)).map_err(|_| Error::Malformed)?;
    Ok((n, rest))
}

/// Decrypt a bundle file (support side, or the operator's own check).
pub fn open_bundle(file: &[u8], sk: &KemPrivateKey) -> Result<Zeroizing<String>> {
    let rest = file.strip_prefix(MAGIC).ok_or(Error::Malformed)?;
    let (stanza_len, rest) = take_u32(rest)?;
    if stanza_len > MAX_STANZA_LEN {
        return Err(Error::Malformed);
    }
    let (stanza, blob) = rest.split_at_checked(stanza_len).ok_or(Error::Malformed)?;
    let stanza = WrapStanza::decode(stanza)?;
    // HPKE does not cover `recipient_ref`, so check it names this key.
    if stanza.recipient_ref() != &sha256(&[&sk.public_key().to_bytes()]) {
        return Err(Error::Malformed);
    }
    let parsed = object::parse(blob)?;
    if parsed.header.object_type != ObjectType::ExportPackage {
        return Err(Error::Malformed);
    }
    let ck = stanza.open_hpke_ck(sk, &wrap_context(), &parsed.object_hash())?;
    let padded = parsed.open_bounded(&ck, MAX_PADDED_LEN)?;
    let (len, rest) = take_u32(&padded)?;
    if len > MAX_TEXT_LEN {
        return Err(Error::Malformed);
    }
    let (text, padding) = rest.split_at_checked(len).ok_or(Error::Malformed)?;
    if padding.iter().any(|b| *b != 0) {
        return Err(Error::Malformed);
    }
    let text = core::str::from_utf8(text).map_err(|_| Error::Malformed)?;
    Ok(Zeroizing::new(text.to_owned()))
}
