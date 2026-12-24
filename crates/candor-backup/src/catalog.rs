// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a store contains, judged only by pinned keys and verified anchors.

use crate::anchor::{AnchorFloor, AnchorLog, AnchoredLink};
use crate::error::{Error, Refusal, Result, StoreError};
use crate::ids::{ChainId, ObjectName, SetId};
use crate::link::{LINK_LEN, SetLink, genesis_hash};
use crate::store::{ObjectInfo, ReadOnlyStore};
use crate::trust::TrustStore;
use std::collections::{BTreeMap, BTreeSet};

/// Verified view of a store.
#[derive(Debug)]
pub(crate) struct Catalog {
    pub(crate) objects: BTreeMap<ObjectName, ObjectInfo>,
    /// Names that are not part of the format.
    pub(crate) foreign: Vec<String>,
    pub(crate) anchors: AnchorLog,
    /// Commit records with a valid signature, per chain and position.
    links: BTreeMap<ChainId, BTreeMap<u64, Vec<SetLink>>>,
    /// Sets whose commit record did not verify.
    pub(crate) bad_records: Vec<(SetId, Error)>,
}

/// How far a set is covered by anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coverage {
    Anchored,
    /// Chained to the newest anchored set but newer than the newest anchor.
    Tail,
}

impl Catalog {
    pub(crate) fn load(
        store: &dyn ReadOnlyStore,
        trust: &TrustStore,
        floor: AnchorFloor,
    ) -> Result<Self> {
        let mut objects = BTreeMap::new();
        let mut foreign = Vec::new();
        for o in store.list()? {
            match ObjectName::parse(&o.name) {
                Some(n) => {
                    objects.insert(n, o);
                }
                None => foreign.push(o.name),
            }
        }
        let ids: Vec<_> = objects
            .keys()
            .filter_map(|n| match n {
                ObjectName::Anchor(a) => Some(*a),
                _ => None,
            })
            .collect();
        let anchors = AnchorLog::load(store, &ids, trust.anchor_key(), floor)?;
        let mut me = Self {
            objects,
            foreign,
            anchors,
            links: BTreeMap::new(),
            bad_records: Vec::new(),
        };
        for id in me.set_ids() {
            if !me.objects.contains_key(&ObjectName::Signature(id)) {
                continue;
            }
            match read_link(store, trust, id) {
                Ok(l) => me
                    .links
                    .entry(l.chain)
                    .or_default()
                    .entry(l.seq)
                    .or_default()
                    .push(l),
                Err(Error::Store(e)) if e != StoreError::TooLarge => return Err(e.into()),
                Err(e) => me.bad_records.push((id, e)),
            }
        }
        Ok(me)
    }

    pub(crate) fn set_ids(&self) -> BTreeSet<SetId> {
        self.objects.keys().filter_map(ObjectName::set_id).collect()
    }

    pub(crate) fn links(&self) -> impl Iterator<Item = &SetLink> {
        self.links.values().flat_map(BTreeMap::values).flatten()
    }

    fn at(&self, chain: ChainId, seq: u64) -> &[SetLink] {
        self.links
            .get(&chain)
            .and_then(|m| m.get(&seq))
            .map_or(&[], Vec::as_slice)
    }

    /// What the anchors say about a chain position; `None` for the unanchored tail.
    pub(crate) fn anchored_at(&self, chain: ChainId, seq: u64) -> Option<&AnchoredLink> {
        self.anchors.chains.get(&chain).and_then(|m| m.get(&seq))
    }

    /// First position after the anchored part and the link hash it must refer to.
    fn anchored_end(&self, chain: ChainId) -> (u64, [u8; 32]) {
        self.anchors
            .chains
            .get(&chain)
            .and_then(BTreeMap::last_key_value)
            .map_or((0, genesis_hash(chain)), |(s, l)| {
                (s.saturating_add(1), l.hash)
            })
    }

    /// Sets after the anchored part, in order. Every signed record after it must be part
    /// of one unbroken chain: a dropped or reordered set is an error, not a shorter tail.
    fn tail(&self, chain: ChainId) -> Result<Vec<SetLink>> {
        let (end, mut prev) = self.anchored_end(chain);
        let mut out = Vec::new();
        let Some(records) = self.links.get(&chain) else {
            return Ok(out);
        };
        for ((seq, links), expected) in records.range(end..).zip(end..) {
            let [link] = links.as_slice() else {
                return Err(Refusal::ChainFork.into());
            };
            if *seq != expected || link.prev != prev {
                return Err(Refusal::ChainBroken.into());
            }
            prev = link.link_hash();
            out.push(*link);
        }
        Ok(out)
    }

    /// An anchored set must refer to the anchored set before it.
    fn check_prev(&self, link: &SetLink) -> Result<()> {
        let before = match link.seq.checked_sub(1) {
            None => Some(genesis_hash(link.chain)),
            Some(s) => self.anchored_at(link.chain, s).map(|a| a.hash),
        };
        // `None`: the predecessor is older than the oldest retained anchor.
        if before.is_none_or(|h| h == link.prev) {
            Ok(())
        } else {
            Err(Refusal::ChainBroken.into())
        }
    }

    /// The set at an anchored position, or the reason it cannot be used.
    pub(crate) fn anchored(&self, chain: ChainId, seq: u64, hash: &[u8; 32]) -> Result<SetLink> {
        let here = self.at(chain, seq);
        match here.iter().find(|l| l.link_hash() == *hash) {
            Some(l) => self.check_prev(l).map(|()| *l),
            None if here.is_empty() => Err(Refusal::MissingSet.into()),
            None => Err(Refusal::AnchorMismatch.into()),
        }
    }

    /// Positions of a chain, newest first. An anchored set that is not in the store is an
    /// `Err` entry, so a caller that wants "the latest" cannot silently get an older one.
    pub(crate) fn newest_first(
        &self,
        chain: ChainId,
    ) -> Result<impl Iterator<Item = (u64, Result<(SetLink, Coverage)>)> + '_> {
        let tail = self.tail(chain)?;
        let anchored = self.anchors.chains.get(&chain).into_iter().flatten().rev();
        Ok(tail
            .into_iter()
            .rev()
            .map(|l| (l.seq, Ok((l, Coverage::Tail))))
            .chain(anchored.map(move |(seq, a)| {
                let r = self.anchored(chain, *seq, &a.hash);
                (*seq, r.map(|l| (l, Coverage::Anchored)))
            })))
    }

    /// The commit record of an exact set, with chain and anchor checked.
    pub(crate) fn exact(&self, chain: ChainId, id: SetId) -> Result<(SetLink, Coverage)> {
        if let Some((_, e)) = self.bad_records.iter().find(|(s, _)| *s == id) {
            return Err(*e);
        }
        let Some(link) = self.links().find(|l| l.set_id == id) else {
            return Err(if self.set_ids().contains(&id) {
                Refusal::IncompleteSet.into()
            } else {
                Refusal::NoMatchingSet.into()
            });
        };
        if link.chain != chain {
            return Err(Refusal::WrongSetType.into());
        }
        if let Some(a) = self.anchored_at(chain, link.seq) {
            if a.hash != link.link_hash() {
                return Err(Refusal::AnchorMismatch.into());
            }
            self.check_prev(link)?;
            return Ok((*link, Coverage::Anchored));
        }
        if self.tail(chain)?.contains(link) {
            Ok((*link, Coverage::Tail))
        } else {
            // Older than the oldest anchor.
            Err(Refusal::NotAnchored.into())
        }
    }
}

fn read_link(store: &dyn ReadOnlyStore, trust: &TrustStore, id: SetId) -> Result<SetLink> {
    let max = crate::codec::len_u64(LINK_LEN)?;
    let bytes = store.get(&ObjectName::Signature(id), max)?;
    let (link, sig) = SetLink::parse(&bytes)?;
    let pinned = trust.chain(link.chain).ok_or(Refusal::UnpinnedChain)?;
    let key = pinned.key_for(link.seq).ok_or(Refusal::BadSignature)?;
    link.verify(key, &sig)?;
    // A valid record copied into another set directory is a replay.
    if link.set_id != id {
        return Err(Refusal::ContentMismatch.into());
    }
    Ok(link)
}
