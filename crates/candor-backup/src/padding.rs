// SPDX-License-Identifier: AGPL-3.0-or-later
//! Segment geometry and size classes (19 §5.2, BAK-011).

use crate::error::{Error, Result};
use candor_core::stream::{CHUNK_CT_SIZE, CHUNK_SIZE, PAYLOAD_NONCE_LEN};
use candor_core::suite::AEAD_TAG_LEN;

/// Size of every segment object: 64 MiB.
pub const SEGMENT_LEN: usize = 64 * 1024 * 1024;
/// Most segments one set may have (8 TiB of stored data).
pub const MAX_SEGMENTS: u32 = 131_072;

/// Sizes of a segment object. Production code can only use [`Geometry::V1`]; the smaller
/// sizes of the unit tests do not exist outside `cfg(test)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Geometry {
    segment_len: usize,
}

impl Geometry {
    /// `candor-backup/1`.
    pub(crate) const V1: Self = Self {
        segment_len: SEGMENT_LEN,
    };

    #[cfg(test)]
    pub(crate) const fn test(segment_len: usize) -> Self {
        Self { segment_len }
    }

    /// Stored size of a segment: nonce, then STREAM ciphertext.
    pub(crate) const fn segment_len(self) -> usize {
        self.segment_len
    }

    /// Plaintext bytes one segment carries so that its object is exactly
    /// `segment_len` bytes.
    pub(crate) fn plain_len(self) -> Result<usize> {
        let ct = self
            .segment_len
            .checked_sub(PAYLOAD_NONCE_LEN)
            .ok_or(Error::Limit("geometry"))?;
        let tags = ct
            .div_ceil(CHUNK_CT_SIZE)
            .checked_mul(AEAD_TAG_LEN)
            .ok_or(Error::Limit("geometry"))?;
        let plain = ct.checked_sub(tags).ok_or(Error::Limit("geometry"))?;
        // The last chunk must hold at least one byte.
        if plain.div_ceil(CHUNK_SIZE) != ct.div_ceil(CHUNK_CT_SIZE) {
            return Err(Error::Limit("geometry"));
        }
        Ok(plain)
    }
}

/// Smallest size class that holds `data` segments: a geometric series with ratio 1.25
/// starting at `min`.
pub fn padded_segments(data: u32, min: u32) -> Result<u32> {
    let mut b = min.max(1);
    while b < data {
        b = b
            .checked_mul(5)
            .map(|x| x.div_ceil(4))
            .ok_or(Error::Limit("segments"))?;
    }
    if b > MAX_SEGMENTS {
        return Err(Error::Limit("segments"));
    }
    Ok(b)
}

/// Position of a segment count in the series, or `None` if it is not a size class.
#[must_use]
pub fn size_class(segments: u32, min: u32) -> Option<u32> {
    let mut b = min.max(1);
    let mut class = 0u32;
    while b < segments {
        b = b.checked_mul(5)?.div_ceil(4);
        class = class.checked_add(1)?;
    }
    (b == segments).then_some(class)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// 19 §5.1: a real segment object is exactly 64 MiB.
    #[test]
    fn v1_segment_is_exactly_64_mib() {
        let p = Geometry::V1.plain_len().unwrap();
        let ct = candor_core::stream::ciphertext_len(u64::try_from(p).unwrap()).unwrap();
        assert_eq!(ct + 16, 64 * 1024 * 1024);
    }

    #[test]
    fn series_from_four_and_one() {
        let s: Vec<u32> = [1, 4, 5, 6, 8, 10, 13, 16]
            .iter()
            .map(|n| padded_segments(*n, 4).unwrap())
            .collect();
        assert_eq!(s, [4, 4, 5, 7, 9, 12, 15, 19]);
        assert_eq!(padded_segments(0, 1).unwrap(), 1);
        assert_eq!(padded_segments(2, 1).unwrap(), 2);
        assert_eq!(size_class(5, 4), Some(1));
        assert_eq!(size_class(6, 4), None);
        assert_eq!(padded_segments(u32::MAX, 4), Err(Error::Limit("segments")));
    }
}
