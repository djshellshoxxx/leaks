// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounds-checked big-endian reader for hostile input. Never panics.

use crate::error::{Error, Result};

const SHORT: Error = Error::Malformed("truncated");

#[derive(Debug)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self(b)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(SHORT)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| SHORT)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        self.array::<1>().map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// Read `n` 32-byte hashes; the length is checked before anything is allocated.
    pub(crate) fn hashes(&mut self, n: usize) -> Result<Vec<[u8; 32]>> {
        let bytes = n.checked_mul(32).ok_or(SHORT)?;
        let (chunks, _) = self.take(bytes)?.as_chunks::<32>();
        Ok(chunks.to_vec())
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("trailing data"))
        }
    }
}

pub(crate) fn len_u64(n: usize) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Limit("length"))
}

pub(crate) fn len_u32(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| Error::Limit("length"))
}

pub(crate) fn to_usize(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| Error::Limit("length"))
}
