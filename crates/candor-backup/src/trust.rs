// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pinned verification keys (BAK-027). They come from the install record or BS-CONFIG;
//! a key found in the store is never used.

use crate::error::{Error, Result};
use crate::ids::ChainId;
use crate::policy::{ProducerRole, SetType};
use std::collections::BTreeSet;

/// One pinned manifest chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedChain {
    /// Chain id.
    pub chain: ChainId,
    /// The set type this chain carries.
    pub set_type: SetType,
    /// The role that signs it.
    pub role: ProducerRole,
    /// Ed25519 keys with the first sequence number each is valid for, ascending from 0.
    pub keys: Vec<(u64, [u8; 32])>,
}

impl PinnedChain {
    pub(crate) fn key_for(&self, seq: u64) -> Option<&[u8; 32]> {
        self.keys
            .iter()
            .rev()
            .find(|(from, _)| *from <= seq)
            .map(|(_, k)| k)
    }
}

/// All pinned verification keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStore {
    chains: Vec<PinnedChain>,
    anchor_key: [u8; 32],
}

impl TrustStore {
    /// Validate a pinned configuration: one chain per set type and
    /// role, unique chain ids, and
    /// signing keys that differ between producer roles and from the anchor key. One stolen
    /// producer key then cannot sign for another zone or write anchors.
    pub fn new(chains: Vec<PinnedChain>, anchor_key: [u8; 32]) -> Result<Self> {
        let ids: BTreeSet<_> = chains.iter().map(|c| c.chain).collect();
        let types: BTreeSet<_> = chains.iter().map(|c| (c.set_type, c.role as u8)).collect();
        if ids.len() != chains.len() || types.len() != chains.len() {
            return Err(Error::Policy("duplicate pinned chain"));
        }
        for c in &chains {
            if !c.set_type.allows_role(c.role) {
                return Err(Error::Policy("pinned chain role"));
            }
            let ascending = c.keys.windows(2).all(|w| match w {
                [(a, _), (b, _)] => a < b,
                _ => false,
            });
            if c.keys.first().map(|(s, _)| *s) != Some(0) || !ascending {
                return Err(Error::Policy("pinned key epochs"));
            }
            for (_, k) in &c.keys {
                let shared = chains
                    .iter()
                    .filter(|o| o.role != c.role)
                    .flat_map(|o| &o.keys)
                    .any(|(_, other)| other == k);
                if *k == anchor_key || shared {
                    return Err(Error::Policy("signing keys are not separated"));
                }
            }
        }
        Ok(Self { chains, anchor_key })
    }

    pub(crate) fn chains(&self) -> &[PinnedChain] {
        &self.chains
    }

    pub(crate) fn chain(&self, id: ChainId) -> Option<&PinnedChain> {
        self.chains.iter().find(|c| c.chain == id)
    }

    /// The only chain of a set type.
    pub(crate) fn for_type(&self, t: SetType) -> Result<&PinnedChain> {
        let mut of_type = self.chains.iter().filter(|c| c.set_type == t);
        match (of_type.next(), of_type.next()) {
            (Some(c), None) => Ok(c),
            _ => Err(Error::Policy("no single pinned chain for this set type")),
        }
    }

    /// BS-SECRETS has one chain per host role.
    pub(crate) fn secrets_of(&self, role: ProducerRole) -> Result<&PinnedChain> {
        self.chains
            .iter()
            .find(|c| c.set_type == SetType::Secrets && c.role == role)
            .ok_or(Error::Policy("no pinned BS-SECRETS chain for this role"))
    }

    pub(crate) fn anchor_key(&self) -> &[u8; 32] {
        &self.anchor_key
    }
}
