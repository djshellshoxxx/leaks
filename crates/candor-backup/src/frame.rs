// SPDX-License-Identifier: AGPL-3.0-or-later
//! Framing of the plaintext content stream of a set, before segmentation.
//!
//! ```text
//! preamble  01 version=1 run_id[16]
//! item      02 kind name_len name records:u64
//! data      03 len:u32 bytes
//! item end  04 total:u64
//! end       05, then zeros to the end of the last data segment
//! ```

use crate::codec::len_u32;
use crate::error::{Error, Result, SourceError};
use crate::ids::RunId;
use crate::manifest::MAX_LOGICAL_ITEMS;
use crate::policy::{ItemKind, RESERVED_COUNT_KEYS, SetType, check_item_name, names_vault};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

const PREAMBLE: u8 = 1;
const ITEM: u8 = 2;
const DATA: u8 = 3;
const ITEM_END: u8 = 4;
const END: u8 = 5;
const VERSION: u8 = 1;
const MAX_FRAME_HEAD: usize = 3 + 255 + 8;

/// Description of one item in a set.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemMeta {
    /// Kind.
    pub kind: ItemKind,
    /// Name: `[a-z0-9_.-]`, 1 to 128 bytes.
    pub name: String,
    /// Rows for a table, entries for a log, 1 for a single object such as a blob.
    pub records: u64,
}

/// Names (blob ids) stay out of debug output.
impl core::fmt::Debug for ItemMeta {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ItemMeta")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Receives the items of a set during a restore, in the order they were written.
pub trait ItemSink {
    /// An item starts.
    fn begin_item(&mut self, meta: &ItemMeta) -> core::result::Result<(), SourceError>;
    /// Next bytes of the current item.
    fn write(&mut self, bytes: &[u8]) -> core::result::Result<(), SourceError>;
    /// The current item is complete.
    fn end_item(&mut self) -> core::result::Result<(), SourceError>;
}

pub(crate) type Counts = BTreeMap<String, u64>;

fn count(counts: &mut Counts, meta: &ItemMeta) -> Result<()> {
    let key = meta.kind.count_key().unwrap_or(&meta.name);
    let n = counts.entry(key.to_owned()).or_insert(0);
    *n = n.checked_add(meta.records).ok_or(Error::Limit("records"))?;
    if counts.len() > MAX_LOGICAL_ITEMS {
        return Err(Error::Limit("logical items"));
    }
    Ok(())
}

fn check_item(set: SetType, meta: &ItemMeta) -> Result<()> {
    check_item_name(&meta.name)?;
    if meta.kind == ItemKind::Table && RESERVED_COUNT_KEYS.contains(&meta.name.as_str()) {
        return Err(Error::Policy("reserved table name"));
    }
    if set.allows_item(meta.kind, &meta.name) {
        Ok(())
    } else {
        Err(Error::Policy("item not allowed in this set type"))
    }
}

/// Encodes frames; the caller stores the returned bytes.
#[derive(Debug)]
pub(crate) struct FrameEncoder {
    set: SetType,
    open: Option<u64>,
    counts: Counts,
    has_dump: bool,
}

impl FrameEncoder {
    pub(crate) fn new(set: SetType, run: RunId) -> (Self, Vec<u8>) {
        let mut v = vec![PREAMBLE, VERSION];
        v.extend_from_slice(run.as_bytes());
        let me = Self {
            set,
            open: None,
            counts: Counts::new(),
            has_dump: false,
        };
        (me, v)
    }

    pub(crate) fn begin(&mut self, meta: &ItemMeta) -> Result<Vec<u8>> {
        if self.open.is_some() {
            return Err(Error::Policy("item already open"));
        }
        check_item(self.set, meta)?;
        count(&mut self.counts, meta)?;
        self.has_dump |= meta.kind == ItemKind::DatabaseDump;
        self.open = Some(0);
        let len = u8::try_from(meta.name.len()).map_err(|_| Error::Limit("item name"))?;
        let mut v = vec![ITEM, meta.kind as u8, len];
        v.extend_from_slice(meta.name.as_bytes());
        v.extend_from_slice(&meta.records.to_be_bytes());
        Ok(v)
    }

    /// Declare the rows of a table inside an opaque database dump.
    pub(crate) fn declare_rows(&mut self, table: &str, rows: u64) -> Result<()> {
        check_item_name(table)?;
        if !self.has_dump || names_vault(table) || RESERVED_COUNT_KEYS.contains(&table) {
            return Err(Error::Policy("row count declaration"));
        }
        if self.counts.len() >= MAX_LOGICAL_ITEMS {
            return Err(Error::Limit("logical items"));
        }
        if self.counts.insert(table.to_owned(), rows).is_some() {
            return Err(Error::Policy("row count declared twice"));
        }
        Ok(())
    }

    /// Head of a data frame that announces `len` bytes.
    pub(crate) fn data_head(&mut self, len: usize) -> Result<[u8; 5]> {
        let total = self.open.as_mut().ok_or(Error::Policy("no open item"))?;
        let n = len_u32(len)?;
        *total = total.checked_add(n.into()).ok_or(Error::Limit("item"))?;
        let [a, b, c, d] = n.to_be_bytes();
        Ok([DATA, a, b, c, d])
    }

    pub(crate) fn end(&mut self) -> Result<Vec<u8>> {
        let total = self.open.take().ok_or(Error::Policy("no open item"))?;
        let mut v = vec![ITEM_END];
        v.extend_from_slice(&total.to_be_bytes());
        Ok(v)
    }

    pub(crate) fn finish(self) -> Result<([u8; 1], Counts)> {
        if self.open.is_some() {
            return Err(Error::Policy("item still open"));
        }
        Ok(([END], self.counts))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Preamble,
    Frame,
    Data(usize),
    Done,
}

/// Incremental strict decoder.
#[derive(Debug)]
pub(crate) struct FrameDecoder {
    set: SetType,
    state: State,
    head: Zeroizing<Vec<u8>>,
    /// Bytes seen in the open item.
    open: Option<u64>,
    run: Option<RunId>,
    counts: Counts,
    has_dump: bool,
}

const BAD: Error = Error::Malformed("content frame");

impl FrameDecoder {
    pub(crate) fn new(set: SetType) -> Self {
        Self {
            set,
            state: State::Preamble,
            head: Zeroizing::new(Vec::with_capacity(MAX_FRAME_HEAD)),
            open: None,
            run: None,
            counts: Counts::new(),
            has_dump: false,
        }
    }

    /// The run id, once the preamble was read.
    pub(crate) fn run(&self) -> Option<RunId> {
        self.run
    }

    /// Bytes the current frame head needs, as far as it can be known.
    fn head_len(&self) -> Result<usize> {
        let Some(tag) = self.head.first() else {
            return Ok(1);
        };
        Ok(match (*tag, self.state) {
            (PREAMBLE, State::Preamble) => 18,
            (ITEM, State::Frame) => self
                .head
                .get(2)
                .map_or(3, |n| usize::from(*n).saturating_add(11)),
            (DATA, State::Frame) => 5,
            (ITEM_END, State::Frame) => 9,
            (END, State::Frame) => 1,
            _ => return Err(BAD),
        })
    }

    pub(crate) fn push(&mut self, mut input: &[u8], sink: &mut dyn ItemSink) -> Result<()> {
        while !input.is_empty() {
            match self.state {
                State::Done => {
                    if input.iter().any(|b| *b != 0) {
                        return Err(Error::Malformed("content padding"));
                    }
                    return Ok(());
                }
                State::Data(left) => {
                    let (now, rest) = input.split_at(left.min(input.len()));
                    sink.write(now)?;
                    input = rest;
                    let left = left.saturating_sub(now.len());
                    self.state = if left == 0 {
                        State::Frame
                    } else {
                        State::Data(left)
                    };
                }
                State::Preamble | State::Frame => {
                    let missing = self.head_len()?.saturating_sub(self.head.len());
                    let (now, rest) = input.split_at(missing.min(input.len()));
                    self.head.extend_from_slice(now);
                    input = rest;
                    if self.head.len() == self.head_len()? {
                        self.frame(sink)?;
                        self.head.zeroize();
                    }
                }
            }
        }
        Ok(())
    }

    fn frame(&mut self, sink: &mut dyn ItemSink) -> Result<()> {
        let mut r = crate::codec::Reader::new(&self.head);
        match r.u8()? {
            PREAMBLE => {
                if r.u8()? != VERSION {
                    return Err(BAD);
                }
                self.run = Some(RunId::from_bytes(r.array()?));
                self.state = State::Frame;
            }
            ITEM => {
                if self.open.is_some() {
                    return Err(BAD);
                }
                let kind = ItemKind::from_u8(r.u8()?)?;
                let len = usize::from(r.u8()?);
                let name = core::str::from_utf8(r.take(len)?).map_err(|_| BAD)?;
                let meta = ItemMeta {
                    kind,
                    name: name.to_owned(),
                    records: r.u64()?,
                };
                check_item(self.set, &meta)?;
                count(&mut self.counts, &meta)?;
                self.has_dump |= kind == ItemKind::DatabaseDump;
                self.open = Some(0);
                sink.begin_item(&meta)?;
            }
            DATA => {
                let n = r.u32()?;
                let total = self.open.as_mut().ok_or(BAD)?;
                *total = total.checked_add(n.into()).ok_or(BAD)?;
                if n > 0 {
                    self.state = State::Data(crate::codec::to_usize(n.into())?);
                }
            }
            ITEM_END => {
                if self.open.take() != Some(r.u64()?) {
                    return Err(BAD);
                }
                sink.end_item()?;
            }
            _ => {
                if self.open.is_some() {
                    return Err(BAD);
                }
                self.state = State::Done;
            }
        }
        Ok(())
    }

    /// Check that the stream is complete and that the counts equal the manifest. Returns
    /// the row counts that were only declared for a database dump, for the restore target
    /// to compare with the restored database.
    pub(crate) fn finish(self, manifest: &Counts) -> Result<Counts> {
        if self.state != State::Done {
            return Err(Error::Malformed("content truncated"));
        }
        let mut declared = manifest.clone();
        for (k, n) in &self.counts {
            if declared.remove(k) != Some(*n) {
                return Err(Error::Malformed("item counts"));
            }
        }
        if !declared.is_empty() && !self.has_dump {
            return Err(Error::Malformed("item counts"));
        }
        Ok(declared)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Default)]
    pub(crate) struct Collect(pub(crate) Vec<(ItemMeta, Vec<u8>, bool)>);

    impl ItemSink for Collect {
        fn begin_item(&mut self, m: &ItemMeta) -> core::result::Result<(), SourceError> {
            self.0.push((m.clone(), Vec::new(), false));
            Ok(())
        }
        fn write(&mut self, b: &[u8]) -> core::result::Result<(), SourceError> {
            self.0.last_mut().unwrap().1.extend_from_slice(b);
            Ok(())
        }
        fn end_item(&mut self) -> core::result::Result<(), SourceError> {
            self.0.last_mut().unwrap().2 = true;
            Ok(())
        }
    }

    pub(crate) fn meta(kind: ItemKind, name: &str, records: u64) -> ItemMeta {
        ItemMeta {
            kind,
            name: name.into(),
            records,
        }
    }

    fn stream() -> (Vec<u8>, Counts) {
        let (mut e, mut v) = FrameEncoder::new(SetType::Core, RunId::from_bytes([9; 16]));
        v.extend(
            e.begin(&meta(ItemKind::DatabaseDump, "case_db", 1))
                .unwrap(),
        );
        for part in [&b"abc"[..], b"", b"defg"] {
            v.extend(e.data_head(part.len()).unwrap());
            v.extend_from_slice(part);
        }
        v.extend(e.end().unwrap());
        e.declare_rows("case", 12).unwrap();
        v.extend(e.begin(&meta(ItemKind::Blob, "b1", 1)).unwrap());
        v.extend(e.end().unwrap());
        let (end, counts) = e.finish().unwrap();
        v.extend(end);
        v.extend([0; 10]);
        (v, counts)
    }

    #[test]
    fn decodes_at_every_split() {
        let (v, counts) = stream();
        for step in 1..v.len() {
            let mut d = FrameDecoder::new(SetType::Core);
            let mut c = Collect::default();
            for part in v.chunks(step) {
                d.push(part, &mut c).unwrap();
            }
            assert_eq!(d.run(), Some(RunId::from_bytes([9; 16])));
            assert_eq!(
                d.finish(&counts).unwrap(),
                Counts::from([("case".to_owned(), 12)])
            );
            assert_eq!(c.0.len(), 2);
            assert_eq!(c.0.first().unwrap().1, b"abcdefg");
            assert!(c.0.iter().all(|i| i.2));
        }
    }

    #[test]
    fn every_truncation_is_detected() {
        let (v, counts) = stream();
        let end = v.len() - 10;
        for cut in 0..end {
            let mut d = FrameDecoder::new(SetType::Core);
            d.push(v.get(..cut).unwrap(), &mut Collect::default())
                .unwrap();
            assert!(d.finish(&counts).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn rules_are_enforced_on_both_sides() {
        let (v, mut counts) = stream();
        // The same bytes are refused for a set type that must not hold them.
        let mut d = FrameDecoder::new(SetType::Intake);
        assert!(d.push(&v, &mut Collect::default()).is_err());
        // Non-zero padding.
        let mut dirty = v.clone();
        *dirty.last_mut().unwrap() = 1;
        let mut d = FrameDecoder::new(SetType::Core);
        assert!(d.push(&dirty, &mut Collect::default()).is_err());
        // An item shorter or longer than its end frame says.
        let at = v.windows(9).position(|w| w == [4, 0, 0, 0, 0, 0, 0, 0, 7]);
        let mut wrong = v.clone();
        *wrong.get_mut(at.unwrap() + 8).unwrap() = 8;
        let mut d = FrameDecoder::new(SetType::Core);
        assert!(d.push(&wrong, &mut Collect::default()).is_err());
        // Wrong count.
        counts.insert("blobs".into(), 2);
        let mut d = FrameDecoder::new(SetType::Core);
        d.push(&v, &mut Collect::default()).unwrap();
        assert!(d.finish(&counts).is_err());

        let (mut e, _) = FrameEncoder::new(SetType::Core, RunId::from_bytes([0; 16]));
        assert!(e.data_head(1).is_err());
        assert!(e.end().is_err());
        assert!(e.declare_rows("case", 1).is_err(), "no dump yet");
        assert!(e.begin(&meta(ItemKind::VaultExport, "v", 1)).is_err());
        assert!(e.begin(&meta(ItemKind::Table, "blobs", 1)).is_err());
        e.begin(&meta(ItemKind::DatabaseDump, "db", 1)).unwrap();
        assert!(e.declare_rows("ekv_record", 1).is_err(), "BAK-028");
        assert!(e.begin(&meta(ItemKind::Blob, "b", 1)).is_err());
        assert!(e.finish().is_err());
    }

    proptest! {
        #[test]
        fn decoder_never_panics(b in proptest::collection::vec(0u8..8, 0..400)) {
            let mut d = FrameDecoder::new(SetType::Core);
            let _ = d.push(&b, &mut Collect::default());
            let _ = d.finish(&Counts::new());
        }
    }
}
