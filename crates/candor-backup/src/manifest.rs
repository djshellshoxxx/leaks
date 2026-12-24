// SPDX-License-Identifier: AGPL-3.0-or-later
//! The encrypted set manifest (19 §5.1): canonical JSON with exactly the fields the
//! specification lists.

use crate::codec::{Reader, len_u32, to_usize};
use crate::error::{Error, Result};
use crate::padding::MAX_SEGMENTS;
use crate::policy::{ProducerRole, SetType};
use candor_core::hash::EvidenceHashes;
use candor_core::header::ObjectType;
use candor_core::padding;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Most distinct `logical_items` keys.
pub(crate) const MAX_LOGICAL_ITEMS: usize = 512;
/// Upper bound of the padded manifest plaintext.
pub(crate) const MAX_MANIFEST_LEN: u64 = 64 * 1024 * 1024;

/// 32 bytes, lower-case hex in JSON.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hex32(pub(crate) [u8; 32]);

impl core::fmt::Debug for Hex32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hex32")
    }
}

impl Serialize for Hex32 {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            for nibble in [b >> 4, b & 15] {
                out.push(char::from_digit(nibble.into(), 16).unwrap_or('0'));
            }
        }
        s.serialize_str(&out)
    }
}

impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let (pairs, rest) = s.as_bytes().as_chunks::<2>();
        if pairs.len() != 32 || !rest.is_empty() {
            return Err(D::Error::custom("hex length"));
        }
        let mut out = [0u8; 32];
        for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
            let nibble = |c: u8| {
                char::from(c)
                    .to_digit(16)
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| D::Error::custom("hex"))
            };
            *o = (nibble(*hi)? << 4) | nibble(*lo)?;
        }
        Ok(Self(out))
    }
}

/// Hashes of one segment object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SegmentEntry {
    pub(crate) index: u32,
    pub(crate) blake3: Hex32,
    pub(crate) sha256: Hex32,
}

impl SegmentEntry {
    pub(crate) fn new(index: u32, h: &EvidenceHashes) -> Self {
        Self {
            index,
            blake3: Hex32(h.blake3),
            sha256: Hex32(h.sha256),
        }
    }

    pub(crate) fn matches(&self, h: &EvidenceHashes) -> bool {
        self.sha256.0 == h.sha256 && self.blake3.0 == h.blake3
    }
}

/// The manifest. Readable only with the backup private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Set type.
    pub set_type: SetType,
    /// Creation day.
    pub created_epoch_day: u32,
    /// Producing role.
    pub producer_role: ProducerRole,
    /// Database schema version.
    pub schema_version: u32,
    pub(crate) prev_manifest_hash: Hex32,
    pub(crate) segments: Vec<SegmentEntry>,
    /// Row or object counts, no per-row data.
    pub logical_items: BTreeMap<String, u64>,
    /// Indices of the chaff segments.
    pub(crate) padding_segments: Vec<u32>,
    /// PostgreSQL version.
    pub pg_version: String,
    /// Candor version.
    pub candor_version: String,
}

impl Manifest {
    /// Number of segments that carry data. Data comes first, chaff after it.
    pub(crate) fn data_segments(&self) -> usize {
        self.segments
            .len()
            .saturating_sub(self.padding_segments.len())
    }

    /// `u32 length ‖ JSON ‖ zero padding` up to a size class.
    pub(crate) fn encode_padded(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let json = Zeroizing::new(
            serde_json::to_vec(self).map_err(|_| Error::Malformed("manifest encoding"))?,
        );
        let mut framed = Zeroizing::new(Vec::with_capacity(json.len().saturating_add(4)));
        framed.extend_from_slice(&len_u32(json.len())?.to_be_bytes());
        framed.extend_from_slice(&json);
        let out = padding::pad(ObjectType::ExportPackage, &framed)?;
        if crate::codec::len_u64(out.len())? > MAX_MANIFEST_LEN {
            return Err(Error::Limit("manifest"));
        }
        Ok(out)
    }

    /// Strict inverse of [`Self::encode_padded`]: unknown or repeated fields, a
    /// non-canonical encoding and non-zero padding are rejected.
    pub(crate) fn decode_padded(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let len = to_usize(r.u32()?.into())?;
        let json = r.take(len)?;
        let rest = bytes.len().saturating_sub(len).saturating_sub(4);
        if r.take(rest)?.iter().any(|b| *b != 0) {
            return Err(Error::Malformed("manifest padding"));
        }
        let m: Self = serde_json::from_slice(json).map_err(|_| Error::Malformed("manifest"))?;
        let again = Zeroizing::new(
            serde_json::to_vec(&m).map_err(|_| Error::Malformed("manifest encoding"))?,
        );
        if again.as_slice() != json {
            return Err(Error::Malformed("manifest not canonical"));
        }
        m.validate()?;
        Ok(m)
    }

    fn validate(&self) -> Result<()> {
        let bad = Err(Error::Malformed("manifest"));
        let n = len_u32(self.segments.len())?;
        if n == 0 || n > MAX_SEGMENTS || self.logical_items.len() > MAX_LOGICAL_ITEMS {
            return bad;
        }
        if !self.segments.iter().zip(0u32..).all(|(s, i)| s.index == i) {
            return bad;
        }
        // Chaff is exactly the tail, and at least one segment carries data.
        let first = len_u32(self.data_segments())?;
        if first == 0
            || !self.padding_segments.iter().copied().eq(first..n)
            || self.pg_version.len() > 64
            || self.candor_version.len() > 64
            || !self.set_type.allows_role(self.producer_role)
        {
            return bad;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;

    fn sample() -> Manifest {
        let e = |i| SegmentEntry {
            index: i,
            blake3: Hex32([0xab; 32]),
            sha256: Hex32([1; 32]),
        };
        Manifest {
            set_type: SetType::Core,
            created_epoch_day: 20_000,
            producer_role: ProducerRole::Core,
            schema_version: 3,
            prev_manifest_hash: Hex32([2; 32]),
            segments: (0..4).map(e).collect(),
            logical_items: BTreeMap::from([("case".into(), 7), ("blobs".into(), 9)]),
            padding_segments: vec![2, 3],
            pg_version: "17.2".into(),
            candor_version: "0.1.0".into(),
        }
    }

    fn frame(json: &str) -> Vec<u8> {
        let mut v = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(json.as_bytes());
        v.extend_from_slice(&[0; 9]);
        v
    }

    /// 19 §5.1 field list and §5.4: nothing beyond it.
    #[test]
    fn exact_field_set() {
        let v: serde_json::Value = serde_json::to_value(sample()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "candor_version",
                "created_epoch_day",
                "logical_items",
                "padding_segments",
                "pg_version",
                "prev_manifest_hash",
                "producer_role",
                "schema_version",
                "segments",
                "set_type"
            ]
        );
    }

    #[test]
    fn round_trip_and_strictness() {
        let m = sample();
        let enc = m.encode_padded().unwrap();
        assert_eq!(enc.len(), 262_144);
        assert_eq!(Manifest::decode_padded(&enc).unwrap(), m);

        let json = serde_json::to_string(&m).unwrap();
        assert!(Manifest::decode_padded(&frame(&json)).is_ok());
        for bad in [
            json.replacen('{', "{\"hostname\":\"h\",", 1),
            json.replacen('{', "{ ", 1),
            json.replace("\"blobs\":9", "\"blobs\":9,\"blobs\":9"),
            json.replace("abab", "ABAB"),
            json.replace("[2,3]", "[1,3]"),
            json.replace("[2,3]", "[0,1,2,3]"),
            json.replace("\"index\":1", "\"index\":2"),
            json.replace("\"producer_role\":\"core\"", "\"producer_role\":\"intake\""),
        ] {
            assert_ne!(bad, json);
            assert!(Manifest::decode_padded(&frame(&bad)).is_err(), "{bad}");
        }
        let mut dirty = frame(&json);
        *dirty.last_mut().unwrap() = 1;
        assert!(Manifest::decode_padded(&dirty).is_err());
    }

    proptest! {
        #[test]
        fn decode_never_panics(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = Manifest::decode_padded(&b);
        }
    }
}
