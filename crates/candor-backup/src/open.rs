// SPDX-License-Identifier: AGPL-3.0-or-later
//! Verifying and decrypting one set.

use crate::catalog::Catalog;
use crate::codec::{len_u32, len_u64};
use crate::error::{Error, Refusal, Result, StoreError};
use crate::frame::{Counts, FrameDecoder, ItemMeta, ItemSink};
use crate::header::{MAX_HEADER_LEN, SetHeader};
use crate::ids::{ObjectName, RunId, SetId};
use crate::link::SetLink;
use crate::manifest::{MAX_MANIFEST_LEN, Manifest};
use crate::padding::{Geometry, size_class};
use crate::recipient::{DekUnwrapper, UnwrapRequest};
use crate::store::ReadOnlyStore;
use crate::trust::PinnedChain;
use candor_core::Suite;
use candor_core::hash::{EvidenceHasher, EvidenceHashes, sha256};
use candor_core::secret::ContentKey;
use candor_core::stream::{PAYLOAD_NONCE_LEN, StreamDecryptor, ciphertext_len};

const SUITE: Suite = Suite::CandorStd1;

/// Read an object that must exist.
fn fetch(store: &dyn ReadOnlyStore, name: ObjectName, max: u64) -> Result<Vec<u8>> {
    store.get(&name, max).map_err(|e| match e {
        StoreError::NotFound => Refusal::IncompleteSet.into(),
        // The signed size is known, so a larger object is not the signed one.
        StoreError::TooLarge => Refusal::ContentMismatch.into(),
        other => Error::Store(other),
    })
}

/// Header and manifest checked against the signed commit record.
pub(crate) fn read_header(
    store: &dyn ReadOnlyStore,
    link: &SetLink,
    pinned: &PinnedChain,
) -> Result<SetHeader> {
    let bytes = fetch(store, ObjectName::Header(link.set_id), MAX_HEADER_LEN)?;
    if sha256(&[&bytes]) != link.header_hash {
        return Err(Refusal::ContentMismatch.into());
    }
    let h = SetHeader::decode(&bytes)?;
    if h.set_id != link.set_id {
        return Err(Refusal::ContentMismatch.into());
    }
    if h.class != pinned.set_type.key_class() {
        return Err(Refusal::WrongKeyClass.into());
    }
    let n = len_u32(h.segments.len())?;
    if size_class(n, pinned.set_type.min_segments()).is_none() {
        return Err(Error::Malformed("segment count is not a size class"));
    }
    Ok(h)
}

pub(crate) fn read_manifest_object(
    store: &dyn ReadOnlyStore,
    link: &SetLink,
    header: &SetHeader,
) -> Result<Vec<u8>> {
    let plain = header.manifest.padded_plaintext_len;
    if plain > MAX_MANIFEST_LEN {
        return Err(Error::Limit("manifest"));
    }
    let len = ciphertext_len(plain)?;
    let bytes = fetch(store, ObjectName::Manifest(link.set_id), len)?;
    if sha256(&[&bytes]) != link.manifest_hash || len_u64(bytes.len())? != len {
        return Err(Refusal::ContentMismatch.into());
    }
    Ok(bytes)
}

/// Read one segment and check it against the public hash list.
pub(crate) fn read_segment(
    store: &dyn ReadOnlyStore,
    geometry: Geometry,
    set: SetId,
    index: u32,
    expected_sha256: &[u8; 32],
) -> Result<(Vec<u8>, EvidenceHashes)> {
    let len = geometry.segment_len();
    let bytes = fetch(store, ObjectName::Segment(set, index), len_u64(len)?)?;
    let h = EvidenceHasher::digest(&bytes);
    if bytes.len() != len || h.sha256 != *expected_sha256 {
        return Err(Refusal::ContentMismatch.into());
    }
    Ok((bytes, h))
}

/// A set whose signature, chain, header and manifest verified and whose key is unwrapped.
#[derive(Debug)]
pub(crate) struct OpenSet {
    pub(crate) link: SetLink,
    pub(crate) manifest: Manifest,
    geometry: Geometry,
    dek: ContentKey,
}

struct Discard;
impl ItemSink for Discard {
    fn begin_item(&mut self, _: &ItemMeta) -> core::result::Result<(), crate::SourceError> {
        Ok(())
    }
    fn write(&mut self, _: &[u8]) -> core::result::Result<(), crate::SourceError> {
        Ok(())
    }
    fn end_item(&mut self) -> core::result::Result<(), crate::SourceError> {
        Ok(())
    }
}

impl OpenSet {
    pub(crate) fn open(
        store: &dyn ReadOnlyStore,
        geometry: Geometry,
        pinned: &PinnedChain,
        link: SetLink,
        keys: &dyn DekUnwrapper,
    ) -> Result<Self> {
        let header = read_header(store, &link, pinned)?;
        let sealed = read_manifest_object(store, &link, &header)?;
        let id = keys.recipient_id();
        let wrap = header
            .wraps
            .iter()
            .find(|w| w.recipient == id)
            .ok_or(Refusal::WrongKeyClass)?;
        let dek = keys.unwrap_dek(&UnwrapRequest {
            class: header.class,
            chain: link.chain,
            set: link.set_id,
            wrap,
        })?;
        header.verify_commitment(&dek)?;
        let core = &header.manifest;
        let key = candor_core::stream::StreamDecryptor::for_payload(
            SUITE,
            &dek,
            &core.payload_nonce,
            core.padded_plaintext_len,
        )?;
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(sealed.len()));
        let mut reader = key.reader(sealed.as_slice());
        for chunk in reader.by_ref() {
            plain.extend_from_slice(&chunk?);
        }
        reader.finish()?;
        let manifest = Manifest::decode_padded(&plain)?;

        // The encrypted manifest must repeat what the signed and pinned data say.
        if manifest.set_type != pinned.set_type || manifest.producer_role != pinned.role {
            return Err(Refusal::WrongSetType.into());
        }
        let same_segments = manifest
            .segments
            .iter()
            .map(|s| &s.sha256.0)
            .eq(header.segments.iter());
        if manifest.prev_manifest_hash.0 != link.prev || !same_segments {
            return Err(Refusal::ContentMismatch.into());
        }
        Ok(Self {
            link,
            manifest,
            geometry,
            dek,
        })
    }

    fn segment(&self, store: &dyn ReadOnlyStore, index: usize) -> Result<Vec<u8>> {
        let e = self
            .manifest
            .segments
            .get(index)
            .ok_or(Error::Malformed("segment index"))?;
        let (bytes, h) =
            read_segment(store, self.geometry, self.link.set_id, e.index, &e.sha256.0)?;
        if !e.matches(&h) {
            return Err(Refusal::ContentMismatch.into());
        }
        Ok(bytes)
    }

    fn decrypt_segment(
        &self,
        store: &dyn ReadOnlyStore,
        index: usize,
        frames: &mut FrameDecoder,
        sink: &mut dyn ItemSink,
    ) -> Result<()> {
        // Hash and decrypt the same buffer: a store that changes its answer after the
        // first verification pass gains nothing.
        let object = self.segment(store, index)?;
        let (nonce, body) = object
            .split_first_chunk::<PAYLOAD_NONCE_LEN>()
            .ok_or(Error::Malformed("segment"))?;
        let len = len_u64(self.geometry.plain_len()?)?;
        let mut reader = StreamDecryptor::for_payload(SUITE, &self.dek, nonce, len)?.reader(body);
        for chunk in reader.by_ref() {
            frames.push(&chunk?, sink)?;
        }
        Ok(reader.finish()?)
    }

    /// Verify and decode the whole set, chaff included, without handing out anything.
    /// Returns the run id.
    pub(crate) fn verify(&self, store: &dyn ReadOnlyStore) -> Result<RunId> {
        for i in self.manifest.data_segments()..self.manifest.segments.len() {
            self.segment(store, i)?;
        }
        self.stream(store, &mut Discard).map(|(run, _)| run)
    }

    /// Hand every item to `sink`. Returns the run id and the row counts declared for a
    /// database dump. On an error the sink has received partial data and must discard it.
    pub(crate) fn stream(
        &self,
        store: &dyn ReadOnlyStore,
        sink: &mut dyn ItemSink,
    ) -> Result<(RunId, Counts)> {
        let mut frames = FrameDecoder::new(self.manifest.set_type);
        for i in 0..self.manifest.data_segments() {
            self.decrypt_segment(store, i, &mut frames, sink)?;
        }
        let run = frames.run().ok_or(Error::Malformed("content truncated"))?;
        Ok((run, frames.finish(&self.manifest.logical_items)?))
    }

    /// The run id, from the first segment only.
    pub(crate) fn peek_run(&self, store: &dyn ReadOnlyStore) -> Result<RunId> {
        let mut frames = FrameDecoder::new(self.manifest.set_type);
        self.decrypt_segment(store, 0, &mut frames, &mut Discard)?;
        frames.run().ok_or(Error::Malformed("content truncated"))
    }
}

/// Structural check of one set without any key: header, manifest and all segments match
/// the signed hashes.
pub(crate) fn verify_public(
    store: &dyn ReadOnlyStore,
    geometry: Geometry,
    catalog: &Catalog,
    link: &SetLink,
    pinned: &PinnedChain,
) -> Result<u32> {
    let header = read_header(store, link, pinned)?;
    read_manifest_object(store, link, &header)?;
    for (h, i) in header.segments.iter().zip(0u32..) {
        if !catalog
            .objects
            .contains_key(&ObjectName::Segment(link.set_id, i))
        {
            return Err(Refusal::IncompleteSet.into());
        }
        read_segment(store, geometry, link.set_id, i, h)?;
    }
    len_u32(header.segments.len())
}
