// SPDX-License-Identifier: AGPL-3.0-or-later
//! `manifest.sig`: the signed commit record of a set and its place in the hash chain.
//!
//! The signature covers what 19 §5.1 lists (set id, header hash, manifest hash, previous
//! link) plus the chain id and the sequence number, under a fixed context string, so a
//! record cannot be moved to another chain or position.

use crate::codec::Reader;
use crate::error::{Error, Refusal, Result};
use crate::ids::{ChainId, Day, SetId};
use candor_core::hash::sha256;
use candor_core::sig::{SigningKey, verify_strict};

const MAGIC: &[u8; 4] = b"CBS1";
const SIG_CONTEXT: &[u8] = b"candor-backup/1 manifest-sig";
const LINK_DOMAIN: &[u8] = b"candor-backup/1 link";
const GENESIS_DOMAIN: &[u8] = b"candor-backup/1 genesis";
const BODY_LEN: usize = 4 + 16 + 8 + 16 + 32 * 3;
/// Exact size of a commit record.
pub(crate) const LINK_LEN: usize = BODY_LEN + 64;

/// Previous-link value of the first set of a chain.
#[must_use]
pub fn genesis_hash(chain: ChainId) -> [u8; 32] {
    sha256(&[GENESIS_DOMAIN, chain.as_bytes()])
}

/// A commit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetLink {
    /// Chain.
    pub chain: ChainId,
    /// Position in the chain, from 0.
    pub seq: u64,
    /// The set.
    pub set_id: SetId,
    pub(crate) header_hash: [u8; 32],
    pub(crate) manifest_hash: [u8; 32],
    pub(crate) prev: [u8; 32],
}

/// A commit record and the creation day from the encrypted manifest. Only the producer
/// side knows the day without a key; anchoring uses it to notice a set that is too late.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatedLink {
    /// The record.
    pub link: SetLink,
    /// Creation day of the set.
    pub day: Day,
}

impl SetLink {
    fn body(&self) -> [u8; BODY_LEN] {
        let mut out = [0u8; BODY_LEN];
        let seq = self.seq.to_be_bytes();
        let src = MAGIC
            .iter()
            .chain(self.chain.as_bytes())
            .chain(&seq)
            .chain(self.set_id.as_bytes())
            .chain(&self.header_hash)
            .chain(&self.manifest_hash)
            .chain(&self.prev);
        for (o, b) in out.iter_mut().zip(src) {
            *o = *b;
        }
        out
    }

    /// Hash the next set of the chain and the anchors refer to.
    #[must_use]
    pub fn link_hash(&self) -> [u8; 32] {
        sha256(&[LINK_DOMAIN, &self.body()])
    }

    pub(crate) fn sign(&self, key: &SigningKey) -> Vec<u8> {
        let body = self.body();
        let sig = candor_core::sig::sign_with_context(key, SIG_CONTEXT, &[&body]);
        let mut v = body.to_vec();
        v.extend_from_slice(&sig);
        v
    }

    /// Parse without verifying: the chain id selects the key to verify with.
    pub(crate) fn parse(bytes: &[u8]) -> Result<(Self, [u8; 64])> {
        let mut r = Reader::new(bytes);
        if &r.array::<4>()? != MAGIC {
            return Err(Error::Malformed("commit record"));
        }
        let link = Self {
            chain: ChainId::from_bytes(r.array()?),
            seq: r.u64()?,
            set_id: SetId::from_bytes(r.array()?),
            header_hash: r.array()?,
            manifest_hash: r.array()?,
            prev: r.array()?,
        };
        let sig = r.array()?;
        r.finish()?;
        Ok((link, sig))
    }

    pub(crate) fn verify(&self, key: &[u8; 32], sig: &[u8; 64]) -> Result<()> {
        let mut msg = SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&self.body());
        verify_strict(key, &msg, sig).map_err(|_| Refusal::BadSignature.into())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use proptest::prelude::*;

    fn link() -> SetLink {
        SetLink {
            chain: ChainId::from_bytes([1; 16]),
            seq: 5,
            set_id: SetId::from_bytes([2; 16]),
            header_hash: [3; 32],
            manifest_hash: [4; 32],
            prev: [5; 32],
        }
    }

    #[test]
    fn every_signed_byte_matters() {
        let k = SigningKey::from_seed(&[7; 32]);
        let good = link().sign(&k);
        assert_eq!(good.len(), LINK_LEN);
        let (l, s) = SetLink::parse(&good).unwrap();
        assert_eq!(l, link());
        l.verify(&k.verifying_key_bytes(), &s).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            let r = SetLink::parse(&bad).and_then(|(l, s)| l.verify(&k.verifying_key_bytes(), &s));
            assert!(r.is_err(), "byte {i}");
        }
        assert!(SetLink::parse(&good[1..]).is_err());
    }

    proptest! {
        #[test]
        fn parse_never_panics(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = SetLink::parse(&b);
        }
    }
}
