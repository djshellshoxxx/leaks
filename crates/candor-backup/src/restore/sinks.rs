// SPDX-License-Identifier: AGPL-3.0-or-later
//! Item sinks of the restore engine.

use super::TargetResult;
use crate::error::{Error, Result, SourceError};
use crate::frame::{ItemMeta, ItemSink};
use crate::policy::ItemKind;
use zeroize::Zeroizing;

/// Largest erasure log or deletion list held in memory.
const MAX_LOG_LEN: usize = 256 * 1024 * 1024;

/// Collects the one item that holds a signed list.
pub(super) struct LogCapture {
    wanted: fn(ItemKind, &str) -> bool,
    on: bool,
    items: Vec<Zeroizing<Vec<u8>>>,
}

impl LogCapture {
    pub(super) fn new(wanted: fn(ItemKind, &str) -> bool) -> Self {
        Self {
            wanted,
            on: false,
            items: Vec::new(),
        }
    }

    pub(super) fn single(self) -> Result<Zeroizing<Vec<u8>>> {
        let [one] = <[_; 1]>::try_from(self.items)
            .map_err(|_| Error::Malformed("expected exactly one signed list"))?;
        Ok(one)
    }
}

impl ItemSink for LogCapture {
    fn begin_item(&mut self, meta: &ItemMeta) -> TargetResult<()> {
        self.on = (self.wanted)(meta.kind, &meta.name);
        if self.on {
            self.items.push(Zeroizing::new(Vec::new()));
        }
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> TargetResult<()> {
        if let (true, Some(v)) = (self.on, self.items.last_mut()) {
            if v.len().saturating_add(bytes.len()) > MAX_LOG_LEN {
                return Err(SourceError::Failed);
            }
            v.extend_from_slice(bytes);
        }
        Ok(())
    }

    fn end_item(&mut self) -> TargetResult<()> {
        self.on = false;
        Ok(())
    }
}

/// Drops onion keys on their way to the sink.
pub(super) struct Withhold<'a> {
    sink: &'a mut dyn ItemSink,
    hostile: bool,
    skipping: bool,
    pub(super) withheld: usize,
}

impl<'a> Withhold<'a> {
    pub(super) fn new(sink: &'a mut dyn ItemSink, hostile: bool) -> Self {
        Self {
            sink,
            hostile,
            skipping: false,
            withheld: 0,
        }
    }
}

impl ItemSink for Withhold<'_> {
    fn begin_item(&mut self, meta: &ItemMeta) -> TargetResult<()> {
        self.skipping = self.hostile && meta.kind == ItemKind::OnionKey;
        if self.skipping {
            self.withheld = self.withheld.saturating_add(1);
            return Ok(());
        }
        self.sink.begin_item(meta)
    }

    fn write(&mut self, bytes: &[u8]) -> TargetResult<()> {
        if self.skipping {
            return Ok(());
        }
        self.sink.write(bytes)
    }

    fn end_item(&mut self) -> TargetResult<()> {
        if self.skipping {
            self.skipping = false;
            return Ok(());
        }
        self.sink.end_item()
    }
}
