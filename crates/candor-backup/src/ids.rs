// SPDX-License-Identifier: AGPL-3.0-or-later
//! Identifiers and object names. Object names are random or numeric only (BAK-010):
//! no dates, hostnames, set types or case references.

use crate::error::{Error, Result};
use core::fmt;

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Length of 128 bits in unpadded base32.
const B32_LEN: usize = 26;

fn b32_encode(id: &[u8; 16]) -> String {
    let n = u128::from_be_bytes(*id);
    // 26 symbols carry 130 bits: the last symbol holds 3 id bits and 2 zero bits.
    (0..B32_LEN)
        .rev()
        .map(|i| {
            let shift = i.saturating_mul(5).saturating_sub(2);
            let v = if i == 0 { n << 2 } else { n >> shift };
            let sym = usize::try_from(v & 31).unwrap_or(0);
            char::from(B32.get(sym).copied().unwrap_or(b'a'))
        })
        .collect()
}

fn b32_decode(s: &str) -> Option<[u8; 16]> {
    if s.len() != B32_LEN {
        return None;
    }
    let mut n: u128 = 0;
    for (i, c) in s.bytes().enumerate() {
        let v = u128::try_from(B32.iter().position(|b| *b == c)?).ok()?;
        n = if i == B32_LEN.saturating_sub(1) {
            if v & 3 != 0 {
                return None;
            }
            (n << 3) | (v >> 2)
        } else {
            (n << 5) | v
        };
    }
    Some(n.to_be_bytes())
}

macro_rules! id_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Fresh random id from the OS CSPRNG.
            pub fn generate() -> Result<Self> {
                let mut b = [0u8; 16];
                candor_core::fill_random(&mut b)?;
                Ok(Self(b))
            }

            /// From raw bytes.
            #[must_use]
            pub const fn from_bytes(b: [u8; 16]) -> Self {
                Self(b)
            }

            /// Raw bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }
    };
}

id_type!(
    /// Random 128-bit set id; also the directory name of the set.
    SetId
);
id_type!(
    /// Opaque random id of one manifest chain. Which set type a chain carries is known
    /// only from the pinned trust configuration, never from the store.
    ChainId
);
id_type!(
    /// Random id shared by all sets of one backup run (BS-CORE and its BS-ERASURE). It is
    /// stored only inside the encrypted content.
    RunId
);
id_type!(
    /// Random object id of an anchor.
    AnchorId
);

/// UTC day number (days since 1970-01-01). The crate knows no finer time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(pub u32);

impl Day {
    /// Day `n` days later.
    pub fn plus(self, n: u32) -> Result<Self> {
        self.0.checked_add(n).map(Self).ok_or(Error::Limit("day"))
    }
}

/// The name of an object in a backup store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectName {
    /// `set/<id>/header.bin`
    Header(SetId),
    /// `set/<id>/manifest.enc`
    Manifest(SetId),
    /// `set/<id>/manifest.sig`: written last, so its presence commits the set.
    Signature(SetId),
    /// `set/<id>/seg/NNNNNN`
    Segment(SetId, u32),
    /// `anchor/<id>`
    Anchor(AnchorId),
}

impl ObjectName {
    /// Parse a name returned by a store listing. Anything not produced by `Display` is
    /// rejected.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(id) = s.strip_prefix("anchor/") {
            return b32_decode(id).map(|b| Self::Anchor(AnchorId(b)));
        }
        let (id, rest) = s.strip_prefix("set/")?.split_once('/')?;
        let id = SetId(b32_decode(id)?);
        match rest {
            "header.bin" => Some(Self::Header(id)),
            "manifest.enc" => Some(Self::Manifest(id)),
            "manifest.sig" => Some(Self::Signature(id)),
            _ => {
                let n = rest.strip_prefix("seg/")?;
                if n.len() != 6 || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                n.parse().ok().map(|i| Self::Segment(id, i))
            }
        }
    }

    /// The set the object belongs to.
    #[must_use]
    pub fn set_id(&self) -> Option<SetId> {
        match self {
            Self::Header(s) | Self::Manifest(s) | Self::Signature(s) | Self::Segment(s, _) => {
                Some(*s)
            }
            Self::Anchor(_) => None,
        }
    }
}

impl fmt::Display for ObjectName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(s) => write!(f, "set/{}/header.bin", b32_encode(&s.0)),
            Self::Manifest(s) => write!(f, "set/{}/manifest.enc", b32_encode(&s.0)),
            Self::Signature(s) => write!(f, "set/{}/manifest.sig", b32_encode(&s.0)),
            Self::Segment(s, i) => write!(f, "set/{}/seg/{i:06}", b32_encode(&s.0)),
            Self::Anchor(a) => write!(f, "anchor/{}", b32_encode(&a.0)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn base32_known_values() {
        // RFC 4648 alphabet, lower case, no padding.
        assert_eq!(b32_encode(&[0; 16]), "a".repeat(26));
        assert_eq!(b32_encode(&[0xff; 16]), format!("{}4", "7".repeat(25)));
        assert_eq!(
            b32_encode(b"foobarfoobarfoob"),
            "mzxw6ytbojtg633cmfzgm33pmi"
        );
    }

    proptest! {
        #[test]
        fn names_round_trip(id: [u8; 16], seg in 0u32..1_000_000) {
            let s = SetId(id);
            for n in [ObjectName::Header(s), ObjectName::Manifest(s), ObjectName::Signature(s),
                      ObjectName::Segment(s, seg), ObjectName::Anchor(AnchorId(id))] {
                prop_assert_eq!(ObjectName::parse(&n.to_string()), Some(n));
            }
        }

        #[test]
        fn parse_never_panics_and_is_canonical(s in ".{0,60}") {
            if let Some(n) = ObjectName::parse(&s) {
                prop_assert_eq!(n.to_string(), s);
            }
        }
    }

    /// BAK-010: only the fixed layout is a name.
    #[test]
    fn foreign_names_are_rejected() {
        let id = "a".repeat(26);
        for s in [
            format!("set/{id}/seg/1"),
            format!("set/{id}/seg/0000001"),
            format!("set/{id}/seg/+00001"),
            format!("set/{id}/../header.bin"),
            format!("set/{id}/bs-core.bin"),
            "anchor/2026-12-24".to_owned(),
            format!("set/{}b/header.bin", "a".repeat(25)),
            String::new(),
        ] {
            assert_eq!(ObjectName::parse(&s), None, "{s}");
        }
    }
}
