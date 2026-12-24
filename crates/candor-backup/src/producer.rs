// SPDX-License-Identifier: AGPL-3.0-or-later
//! The producing side: writes one set at a time through a put-only store.
//!
//! Order of writes: segments, header, manifest, durable chain state, commit record. A
//! crash before the state is saved leaves an uncommitted set, which every reader ignores.
//! A crash after it is repaired by [`resume`], which writes the saved commit record again,
//! so the chain neither forks nor loses a link.

use crate::codec::len_u32;
use crate::error::{Error, Result, SourceError, StoreError};
use crate::frame::{FrameEncoder, ItemMeta};
use crate::header::{SetHeader, manifest_core_header};
use crate::ids::{ChainId, Day, ObjectName, RunId, SetId};
use crate::link::{DatedLink, SetLink, genesis_hash};
use crate::manifest::{Hex32, Manifest, SegmentEntry};
use crate::padding::{Geometry, MAX_SEGMENTS, padded_segments};
use crate::policy::{ProducerRole, RetentionPolicy, SetType};
use crate::recipient::BackupRecipient;
use crate::store::{PutOnlyStore, StoreTier};
use candor_core::Suite;
use candor_core::hash::{EvidenceHasher, sha256};
use candor_core::secret::ContentKey;
use candor_core::sig::SigningKey;
use candor_core::stream::{CHUNK_SIZE, StreamEncryptor};
use zeroize::{Zeroize, Zeroizing};

const SUITE: Suite = Suite::CandorStd1;

/// A commit record that was decided but may not be in the store yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCommit {
    /// The set.
    pub set_id: SetId,
    /// Signed record.
    pub record: Vec<u8>,
    /// Lock end.
    pub retain_until: Day,
}

/// Durable position of a producer in its chain. Not secret, but must survive restarts:
/// losing it means starting a new pinned chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    /// Chain.
    pub chain: ChainId,
    /// Sequence number of the next set.
    pub next_seq: u64,
    /// Link hash of the newest set (or the genesis value).
    pub head: [u8; 32],
    /// Creation day of the newest set.
    pub last_day: Day,
    /// Commit record to write again after a crash.
    pub pending: Option<PendingCommit>,
    /// Committed sets that no anchor lists yet: the input of
    /// [`crate::anchor::publish_anchor`]. Kept here so that a crash cannot lose one.
    pub unanchored: Vec<DatedLink>,
}

impl ChainState {
    /// State of a chain without sets.
    #[must_use]
    pub fn genesis(chain: ChainId) -> Self {
        Self {
            chain,
            next_seq: 0,
            head: genesis_hash(chain),
            last_day: Day(0),
            pending: None,
            unanchored: Vec::new(),
        }
    }
}

/// Drop links below `next_link` after an anchor that lists them was published. Skipping
/// this call is harmless: anchoring ignores links it already has.
pub fn forget_anchored(states: &mut dyn ChainStateStore, next_link: u64) -> Result<()> {
    let mut state = states.load()?;
    state.unanchored.retain(|l| l.link.seq >= next_link);
    Ok(states.save(&state)?)
}

/// Durable storage of the chain state. `save` replaces the state atomically and returns
/// only when it is on stable storage.
pub trait ChainStateStore {
    /// Read the state.
    fn load(&self) -> core::result::Result<ChainState, SourceError>;
    /// Replace the state.
    fn save(&mut self, state: &ChainState) -> core::result::Result<(), SourceError>;
}

/// Everything a producer needs. It holds public backup keys only.
#[derive(Debug)]
pub struct Producer {
    chain: ChainId,
    set_type: SetType,
    role: ProducerRole,
    key: SigningKey,
    recipients: Vec<BackupRecipient>,
    retention: RetentionPolicy,
    pub(crate) geometry: Geometry,
}

/// Facts about one set that go into its encrypted manifest.
#[derive(Debug, Clone)]
pub struct SetFacts {
    /// Creation day.
    pub day: Day,
    /// Backup run; BS-CORE and BS-ERASURE of the same run share it (BAK-030).
    pub run: RunId,
    /// Database schema version.
    pub schema_version: u32,
    /// PostgreSQL version.
    pub pg_version: String,
    /// Candor version.
    pub candor_version: String,
}

impl Producer {
    /// Check and assemble a producer.
    pub fn new(
        chain: ChainId,
        set_type: SetType,
        role: ProducerRole,
        key: SigningKey,
        recipients: Vec<BackupRecipient>,
        retention: RetentionPolicy,
    ) -> Result<Self> {
        if !set_type.allows_role(role) {
            return Err(Error::Policy("this role does not produce this set type"));
        }
        if recipients.is_empty() || recipients.iter().any(|r| r.class() != set_type.key_class()) {
            return Err(Error::Policy("backup key class"));
        }
        Ok(Self {
            chain,
            set_type,
            role,
            key,
            recipients,
            retention,
            geometry: Geometry::V1,
        })
    }

    /// Start a set. Repairs an interrupted commit first.
    pub fn begin<'a>(
        &'a self,
        facts: SetFacts,
        store: &'a mut dyn PutOnlyStore,
        states: &'a mut dyn ChainStateStore,
    ) -> Result<SetWriter<'a>> {
        // BAK-004: onion keys and other host secrets never reach an online store.
        if self.set_type == SetType::Secrets && store.tier() != StoreTier::Offline {
            return Err(Error::Policy("BS-SECRETS goes to offline media only"));
        }
        let state = resume(store, states)?;
        if state.chain != self.chain {
            return Err(Error::Policy("chain state belongs to another chain"));
        }
        if facts.day < state.last_day {
            return Err(Error::Policy("clock went backwards"));
        }
        let set_id = SetId::generate()?;
        let dek = ContentKey::generate()?;
        let (frames, preamble) = FrameEncoder::new(self.set_type, facts.run);
        let retain_until = facts.day.plus(self.retention.days(self.set_type))?;
        let mut w = SetWriter {
            producer: self,
            store,
            states,
            state,
            facts,
            set_id,
            retain_until,
            frames,
            segment: None,
            pending: Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)),
            entries: Vec::new(),
            dek,
            poisoned: false,
        };
        w.append(&preamble)?;
        Ok(w)
    }
}

/// Write a commit record that a crash may have kept out of the store. Safe to repeat.
pub fn resume(
    store: &mut dyn PutOnlyStore,
    states: &mut dyn ChainStateStore,
) -> Result<ChainState> {
    let mut state = states.load()?;
    if let Some(p) = &state.pending {
        // The set id is random, so an existing object can only be our own record.
        match store.put_new(&ObjectName::Signature(p.set_id), &p.record, p.retain_until) {
            Ok(()) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(e.into()),
        }
        state.pending = None;
        states.save(&state)?;
    }
    Ok(state)
}

struct OpenSegment {
    enc: StreamEncryptor,
    object: Vec<u8>,
    left: usize,
}

/// Writes one set. Dropping it before [`SetWriter::finish`] leaves an uncommitted set
/// that no reader accepts.
pub struct SetWriter<'a> {
    producer: &'a Producer,
    store: &'a mut dyn PutOnlyStore,
    states: &'a mut dyn ChainStateStore,
    state: ChainState,
    facts: SetFacts,
    set_id: SetId,
    retain_until: Day,
    frames: FrameEncoder,
    segment: Option<OpenSegment>,
    /// Plaintext of the chunk being filled.
    pending: Zeroizing<Vec<u8>>,
    entries: Vec<SegmentEntry>,
    dek: ContentKey,
    poisoned: bool,
}

impl core::fmt::Debug for SetWriter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SetWriter")
    }
}

/// A committed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedSet {
    /// The commit record; its hash goes into the next anchor.
    pub link: SetLink,
    /// Number of segments including chaff.
    pub segments: u32,
}

impl SetWriter<'_> {
    /// Id of the set being written.
    #[must_use]
    pub fn set_id(&self) -> SetId {
        self.set_id
    }

    /// Start an item.
    pub fn begin_item(&mut self, meta: &ItemMeta) -> Result<()> {
        let f = self.frames.begin(meta);
        let f = self.check(f)?;
        self.append(&f)
    }

    /// Append bytes to the open item.
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        for part in bytes.chunks(1 << 24) {
            let head = self.frames.data_head(part.len());
            let head = self.check(head)?;
            self.append(&head)?;
            self.append(part)?;
        }
        Ok(())
    }

    /// Finish the open item.
    pub fn end_item(&mut self) -> Result<()> {
        let f = self.frames.end();
        let f = self.check(f)?;
        self.append(&f)
    }

    /// Record the rows of a table contained in the database dump, for the restore test.
    pub fn declare_rows(&mut self, table: &str, rows: u64) -> Result<()> {
        let r = self.frames.declare_rows(table, rows);
        self.check(r)
    }

    /// Any refused call ends the set: a caller that ignores the error cannot commit it.
    fn check<R>(&mut self, r: Result<R>) -> Result<R> {
        self.poisoned |= r.is_err();
        r
    }

    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        if self.poisoned {
            return Err(Error::Policy("writer already failed"));
        }
        let r = self.append_inner(bytes);
        self.check(r)
    }

    fn append_inner(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let mut seg = match self.segment.take() {
                Some(s) => s,
                None => self.open_segment()?,
            };
            let chunk = seg.left.min(CHUNK_SIZE);
            let room = chunk.saturating_sub(self.pending.len());
            let (now, rest) = bytes.split_at(room.min(bytes.len()));
            self.pending.extend_from_slice(now);
            bytes = rest;
            if self.pending.len() == chunk {
                seg.object
                    .extend_from_slice(&seg.enc.encrypt_chunk(&self.pending)?);
                seg.left = seg.left.saturating_sub(chunk);
                self.pending.zeroize();
            }
            if seg.left == 0 {
                seg.enc.finish()?;
                self.put_segment(&seg.object)?;
            } else {
                self.segment = Some(seg);
            }
        }
        Ok(())
    }

    fn open_segment(&self) -> Result<OpenSegment> {
        let plain = self.producer.geometry.plain_len()?;
        let (enc, nonce) =
            StreamEncryptor::for_payload(SUITE, &self.dek, crate::codec::len_u64(plain)?)?;
        let mut object = Vec::with_capacity(self.producer.geometry.segment_len());
        object.extend_from_slice(&nonce);
        Ok(OpenSegment {
            enc,
            object,
            left: plain,
        })
    }

    fn put_segment(&mut self, object: &[u8]) -> Result<()> {
        let index = len_u32(self.entries.len())?;
        if index >= MAX_SEGMENTS || object.len() != self.producer.geometry.segment_len() {
            return Err(Error::Limit("segments"));
        }
        self.store.put_new(
            &ObjectName::Segment(self.set_id, index),
            object,
            self.retain_until,
        )?;
        self.entries
            .push(SegmentEntry::new(index, &EvidenceHasher::digest(object)));
        Ok(())
    }

    /// Pad, sign and commit the set.
    pub fn finish(mut self) -> Result<CommittedSet> {
        let (dummy, _) = FrameEncoder::new(self.producer.set_type, self.facts.run);
        let (end, counts) = core::mem::replace(&mut self.frames, dummy).finish()?;
        self.append(&end)?;
        // Fill the last data segment with zeros, inside the encryption.
        const ZEROS: [u8; 4096] = [0; 4096];
        while let Some(s) = &self.segment {
            let left = s.left.saturating_sub(self.pending.len());
            let fill = ZEROS.get(..left.min(ZEROS.len())).unwrap_or(&ZEROS);
            self.append(fill)?;
        }

        let data = len_u32(self.entries.len())?;
        let total = padded_segments(data, self.producer.set_type.min_segments())?;
        let mut chaff = vec![0u8; self.producer.geometry.segment_len()];
        for _ in data..total {
            candor_core::fill_random(&mut chaff)?;
            self.put_segment(&chaff)?;
        }

        let manifest = Manifest {
            set_type: self.producer.set_type,
            created_epoch_day: self.facts.day.0,
            producer_role: self.producer.role,
            schema_version: self.facts.schema_version,
            prev_manifest_hash: Hex32(self.state.head),
            segments: core::mem::take(&mut self.entries),
            logical_items: counts,
            padding_segments: (data..total).collect(),
            pg_version: core::mem::take(&mut self.facts.pg_version),
            candor_version: core::mem::take(&mut self.facts.candor_version),
        };
        let plain = manifest.encode_padded()?;
        let len = crate::codec::len_u64(plain.len())?;
        let (enc, nonce) = StreamEncryptor::for_payload(SUITE, &self.dek, len)?;
        let manifest_enc = enc.encrypt_all(&plain)?;

        let core = manifest_core_header(self.set_id, len, nonce);
        let header = SetHeader {
            class: self.producer.set_type.key_class(),
            set_id: self.set_id,
            segments: manifest.segments.iter().map(|s| s.sha256.0).collect(),
            wraps: self
                .producer
                .recipients
                .iter()
                .map(|r| r.wrap(self.producer.chain, self.set_id, &self.dek))
                .collect::<Result<_>>()?,
            mac: core.header_mac(&self.dek)?,
            manifest: core,
        }
        .encode()?;

        let link = SetLink {
            chain: self.producer.chain,
            seq: self.state.next_seq,
            set_id: self.set_id,
            header_hash: sha256(&[&header]),
            manifest_hash: sha256(&[&manifest_enc]),
            prev: self.state.head,
        };
        let until = self.retain_until;
        self.store
            .put_new(&ObjectName::Header(self.set_id), &header, until)?;
        self.store
            .put_new(&ObjectName::Manifest(self.set_id), &manifest_enc, until)?;

        let mut unanchored = core::mem::take(&mut self.state.unanchored);
        unanchored.push(DatedLink {
            link,
            day: self.facts.day,
        });
        self.state = ChainState {
            unanchored,
            chain: self.producer.chain,
            next_seq: link
                .seq
                .checked_add(1)
                .ok_or(Error::Limit("chain length"))?,
            head: link.link_hash(),
            last_day: self.facts.day,
            pending: Some(PendingCommit {
                set_id: self.set_id,
                record: link.sign(&self.producer.key),
                retain_until: until,
            }),
        };
        self.states.save(&self.state)?;
        resume(self.store, self.states)?;
        Ok(CommittedSet {
            link,
            segments: total,
        })
    }
}
