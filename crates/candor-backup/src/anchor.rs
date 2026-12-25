// SPDX-License-Identifier: AGPL-3.0-or-later
//! BS-ANCHOR: signed, hash-chained anchors that list the link hash of every set
//! (BAK-009). They are not encrypted and hold hashes, opaque chain ids and a day.
//!
//! Anchors make a missing set visible even after neighbouring sets have expired. The
//! store itself can still show an old but valid state; only a head witnessed elsewhere
//! (audit checkpoint, monitor, external witness) detects that, see [`AnchorFloor`].

use crate::codec::{Reader, len_u32, to_usize};
use crate::error::{Error, Refusal, Result, SourceError, StoreError};
use crate::ids::{AnchorId, ChainId, Day, ObjectName, SetId};
use crate::link::DatedLink;
use crate::policy::RetentionPolicy;
use crate::store::{PutOnlyStore, ReadOnlyStore};
use candor_core::hash::sha256;
use candor_core::sig::{SigningKey, sign_with_context, verify_strict};
use std::collections::BTreeMap;

const MAGIC: &[u8; 4] = b"CBA1";
const SIG_CONTEXT: &[u8] = b"candor-backup/1 anchor-sig";
const HASH_DOMAIN: &[u8] = b"candor-backup/1 anchor";
const MAX_CHAINS: usize = 64;
const MAX_LINKS: usize = 65_536;
const MAX_ANCHOR_LEN: u64 = 4 * 1024 * 1024;

/// Days by which a manifest may be older than the anchor before it: a set started before
/// midnight can be committed after that anchor was signed.
const ANCHOR_SLACK_DAYS: u32 = 1;

/// A set of this day may be listed by an anchor of day `to` that follows one of day
/// `from`. Anchoring warns and a restore refuses by this one rule.
pub(crate) fn day_fits(day: Day, from: Option<Day>, to: Day) -> bool {
    day <= to && from.is_none_or(|f| day.0.saturating_add(ANCHOR_SLACK_DAYS) >= f.0)
}

/// Links of one chain recorded by one anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AnchoredRun {
    chain: ChainId,
    first_seq: u64,
    links: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Anchor {
    seq: u64,
    prev: [u8; 32],
    day: Day,
    audit_checkpoint: [u8; 32],
    runs: Vec<AnchoredRun>,
}

impl Anchor {
    fn body(&self) -> Result<Vec<u8>> {
        let mut v = MAGIC.to_vec();
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&self.prev);
        v.extend_from_slice(&self.day.0.to_be_bytes());
        v.extend_from_slice(&self.audit_checkpoint);
        let n = u16::try_from(self.runs.len()).map_err(|_| Error::Limit("chains"))?;
        v.extend_from_slice(&n.to_be_bytes());
        for r in &self.runs {
            v.extend_from_slice(r.chain.as_bytes());
            v.extend_from_slice(&r.first_seq.to_be_bytes());
            v.extend_from_slice(&len_u32(r.links.len())?.to_be_bytes());
            for l in &r.links {
                v.extend_from_slice(l);
            }
        }
        Ok(v)
    }

    /// Verify the signature first, then parse.
    fn open(bytes: &[u8], key: &[u8; 32]) -> Result<(Self, [u8; 32])> {
        let (body, sig) = bytes
            .split_last_chunk::<64>()
            .ok_or(Error::Malformed("anchor"))?;
        let mut msg = SIG_CONTEXT.to_vec();
        msg.extend_from_slice(body);
        verify_strict(key, &msg, sig).map_err(|_| Refusal::AnchorForged)?;
        let mut r = Reader::new(body);
        if &r.array::<4>()? != MAGIC {
            return Err(Error::Malformed("anchor"));
        }
        let mut a = Self {
            seq: r.u64()?,
            prev: r.array()?,
            day: Day(r.u32()?),
            audit_checkpoint: r.array()?,
            runs: Vec::new(),
        };
        let n = usize::from(r.u16()?);
        if n > MAX_CHAINS {
            return Err(Error::Limit("chains"));
        }
        for _ in 0..n {
            let chain = ChainId::from_bytes(r.array()?);
            let first_seq = r.u64()?;
            let count = to_usize(r.u32()?.into())?;
            if count > MAX_LINKS {
                return Err(Error::Limit("anchored links"));
            }
            let links = r.hashes(count)?;
            a.runs.push(AnchoredRun {
                chain,
                first_seq,
                links,
            });
        }
        r.finish()?;
        Ok((a, sha256(&[HASH_DOMAIN, body])))
    }
}

/// Durable state of the anchoring job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorState {
    /// Sequence number of the next anchor.
    pub next_seq: u64,
    /// Hash of the newest anchor; hand it to the witness together with its number.
    pub head: [u8; 32],
    /// Day of the newest anchor.
    pub last_day: Day,
    /// Next set position expected per chain.
    pub next_link: BTreeMap<ChainId, u64>,
    /// A signed anchor that may not be in the store yet.
    pub pending: Option<(AnchorId, Vec<u8>, Day)>,
    /// Warning: sets listed by the last [`publish_anchor`] whose day does not fit the
    /// anchors, mostly because an earlier anchor left them out. No restore will ever
    /// accept them and no override exists. Raise an alarm and make new sets.
    pub unrestorable: Vec<SetId>,
}

impl AnchorState {
    /// State before the first anchor.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            next_seq: 0,
            head: [0; 32],
            last_day: Day(0),
            next_link: BTreeMap::new(),
            pending: None,
            unrestorable: Vec::new(),
        }
    }
}

/// Durable, atomic storage of [`AnchorState`].
pub trait AnchorStateStore {
    /// Read the state.
    fn load(&self) -> core::result::Result<AnchorState, SourceError>;
    /// Replace the state; returns when it is on stable storage.
    fn save(&mut self, state: &AnchorState) -> core::result::Result<(), SourceError>;
}

/// Write a signed anchor that a crash may have kept out of the store. Safe to repeat.
pub fn resume_anchor(
    store: &mut dyn PutOnlyStore,
    states: &mut dyn AnchorStateStore,
) -> Result<AnchorState> {
    let mut state = states.load()?;
    if let Some((id, bytes, until)) = &state.pending {
        match store.put_new(&ObjectName::Anchor(*id), bytes, *until) {
            Ok(()) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(e.into()),
        }
        state.pending = None;
        states.save(&state)?;
    }
    Ok(state)
}

/// Sign and publish the next anchor.
///
/// `links` are the sets committed since the last anchor, in chain order; sets that are
/// already anchored are skipped, so passing too many is harmless. A gap is an error.
/// `audit_checkpoint` is the hash of the newest audit checkpoint.
///
/// A set that comes too late is still listed, because leaving it out would stop its chain
/// for good, and is reported in [`AnchorState::unrestorable`]. The caller must check that
/// list after every call. Warnings of an interrupted anchor are carried into the next one.
pub fn publish_anchor(
    key: &SigningKey,
    day: Day,
    audit_checkpoint: [u8; 32],
    links: &[DatedLink],
    store: &mut dyn PutOnlyStore,
    states: &mut dyn AnchorStateStore,
) -> Result<AnchorState> {
    let interrupted = states.load()?.pending.is_some();
    let mut state = resume_anchor(store, states)?;
    if !interrupted {
        state.unrestorable.clear();
    }
    let previous = state.next_seq.checked_sub(1).map(|_| state.last_day);
    if day < state.last_day {
        return Err(Error::Policy("clock went backwards"));
    }
    let mut runs: BTreeMap<ChainId, AnchoredRun> = BTreeMap::new();
    for DatedLink { link: l, day: made } in links {
        let next = state.next_link.entry(l.chain).or_insert(0);
        if l.seq < *next {
            continue;
        }
        if l.seq > *next {
            return Err(Error::Policy("a set is missing from the anchor input"));
        }
        *next = next.checked_add(1).ok_or(Error::Limit("chain length"))?;
        if !day_fits(*made, previous, day) {
            state.unrestorable.push(l.set_id);
        }
        let run = runs.entry(l.chain).or_insert_with(|| AnchoredRun {
            chain: l.chain,
            first_seq: l.seq,
            links: Vec::new(),
        });
        run.links.push(l.link_hash());
        if run.links.len() > MAX_LINKS {
            return Err(Error::Limit("anchored links"));
        }
    }
    if runs.len() > MAX_CHAINS {
        return Err(Error::Limit("chains"));
    }
    let anchor = Anchor {
        seq: state.next_seq,
        prev: state.head,
        day,
        audit_checkpoint,
        runs: runs.into_values().collect(),
    };
    let mut bytes = anchor.body()?;
    state.head = sha256(&[HASH_DOMAIN, &bytes]);
    let sig = sign_with_context(key, SIG_CONTEXT, &[&bytes]);
    bytes.extend_from_slice(&sig);
    if crate::codec::len_u64(bytes.len())? > MAX_ANCHOR_LEN {
        return Err(Error::Limit("anchor"));
    }
    state.next_seq = state
        .next_seq
        .checked_add(1)
        .ok_or(Error::Limit("anchors"))?;
    state.last_day = day;
    let until = day.plus(RetentionPolicy::default().anchor_days())?;
    state.pending = Some((AnchorId::generate()?, bytes, until));
    states.save(&state)?;
    resume_anchor(store, states)
}

/// An anchor head known from a place the backup store cannot influence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorWitness {
    /// Anchor number.
    pub seq: u64,
    /// Anchor hash.
    pub hash: [u8; 32],
}

/// How the caller rules out that the store shows an old state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorFloor {
    /// The store must contain this anchor.
    Witnessed(AnchorWitness),
    /// No witness survived. A restore then needs dual approval
    /// ([`crate::restore::Override::UnwitnessedAnchors`]).
    Unwitnessed,
}

/// One anchored chain position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AnchoredLink {
    pub(crate) hash: [u8; 32],
    /// The set was created no earlier than this day.
    pub(crate) not_before: Day,
    /// `not_before` comes from an earlier anchor. False for the oldest retained anchor,
    /// where it is only an assumption.
    pub(crate) start_proven: bool,
    /// The set was created no later than this day.
    pub(crate) not_after: Day,
    /// Number of the anchor that lists the set.
    pub(crate) anchor: u64,
}

/// The verified anchor sequence of a store.
#[derive(Debug, Clone, Default)]
pub(crate) struct AnchorLog {
    pub(crate) chains: BTreeMap<ChainId, BTreeMap<u64, AnchoredLink>>,
    pub(crate) newest: Option<(u64, Day)>,
    pub(crate) oldest: Option<(u64, Day)>,
    /// Day of every verified anchor object.
    pub(crate) days: BTreeMap<AnchorId, Day>,
    /// Objects under an anchor name that did not verify. They are never used.
    pub(crate) forged: Vec<AnchorId>,
}

impl AnchorLog {
    pub(crate) fn load(
        store: &dyn ReadOnlyStore,
        ids: &[AnchorId],
        key: &[u8; 32],
        floor: AnchorFloor,
    ) -> Result<Self> {
        let mut log = Self::default();
        let mut by_seq: BTreeMap<u64, (Anchor, [u8; 32])> = BTreeMap::new();
        for id in ids {
            let bytes = match store.get(&ObjectName::Anchor(*id), MAX_ANCHOR_LEN) {
                Ok(b) => b,
                Err(StoreError::TooLarge) => {
                    log.forged.push(*id);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let Ok((a, hash)) = Anchor::open(&bytes, key) else {
                log.forged.push(*id);
                continue;
            };
            if by_seq.get(&a.seq).is_some_and(|(_, h)| *h != hash) {
                return Err(Refusal::AnchorChainBroken.into());
            }
            log.days.insert(*id, a.day);
            by_seq.insert(a.seq, (a, hash));
        }
        if let AnchorFloor::Witnessed(w) = floor
            && by_seq.get(&w.seq).is_none_or(|(_, h)| *h != w.hash)
        {
            return Err(Refusal::AnchorRollback.into());
        }
        let mut last: Option<(u64, [u8; 32], Day)> = None;
        for (seq, (a, hash)) in &by_seq {
            // The oldest anchor may be past retention, so the first one seen need not be
            // number 0; from there on the sequence has no gap.
            let linked = match last {
                None => *seq != 0 || a.prev == [0; 32],
                Some((s, h, d)) => s.checked_add(1) == Some(*seq) && a.prev == h && d <= a.day,
            };
            if !linked {
                return Err(Refusal::AnchorChainBroken.into());
            }
            // Anchors are daily, so the sets of the first one are at most a day older.
            let not_before = last.map_or(Day(a.day.0.saturating_sub(1)), |(_, _, d)| d);
            for run in &a.runs {
                let chain = log.chains.entry(run.chain).or_default();
                let expected = chain.last_key_value().map(|(s, _)| s.saturating_add(1));
                if expected.is_some_and(|e| e != run.first_seq) {
                    return Err(Refusal::AnchorChainBroken.into());
                }
                for (i, l) in (run.first_seq..).zip(&run.links) {
                    chain.insert(
                        i,
                        AnchoredLink {
                            hash: *l,
                            not_before,
                            start_proven: last.is_some(),
                            not_after: a.day,
                            anchor: *seq,
                        },
                    );
                }
            }
            last = Some((*seq, *hash, a.day));
        }
        log.newest = last.map(|(s, _, d)| (s, d));
        log.oldest = by_seq.first_key_value().map(|(s, (a, _))| (*s, a.day));
        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn signature_covers_every_byte() {
        let k = SigningKey::from_seed(&[3; 32]);
        let a = Anchor {
            seq: 1,
            prev: [1; 32],
            day: Day(5),
            audit_checkpoint: [2; 32],
            runs: vec![AnchoredRun {
                chain: ChainId::from_bytes([4; 16]),
                first_seq: 9,
                links: vec![[5; 32], [6; 32]],
            }],
        };
        let mut v = a.body().unwrap();
        v.extend(sign_with_context(&k, SIG_CONTEXT, &[&a.body().unwrap()]));
        assert_eq!(Anchor::open(&v, &k.verifying_key_bytes()).unwrap().0, a);
        for i in 0..v.len() {
            let mut bad = v.clone();
            bad[i] ^= 0x10;
            assert!(Anchor::open(&bad, &k.verifying_key_bytes()).is_err());
        }
    }

    proptest! {
        /// Parsing is reached only behind a valid signature; exercise it with one.
        #[test]
        fn parse_never_panics(mut b in proptest::collection::vec(any::<u8>(), 0..300), magic: bool) {
            if magic && b.len() > 4 {
                b[..4].copy_from_slice(MAGIC);
            }
            let k = SigningKey::from_seed(&[3; 32]);
            let sig = sign_with_context(&k, SIG_CONTEXT, &[&b]);
            b.extend_from_slice(&sig);
            let _ = Anchor::open(&b, &k.verifying_key_bytes());
        }
    }
}
