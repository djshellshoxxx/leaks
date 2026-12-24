// SPDX-License-Identifier: AGPL-3.0-or-later
//! The per-bundle HMAC key, configuration value hashes and address pseudonyms
//! (32 §8 "Transformations").
//!
//! A fresh random key per bundle means hashes of the same value differ between
//! bundles, and a low-entropy value (a time zone, a channel name) cannot be
//! recovered from a bundle by guessing. The key stays with the operator
//! (`bundle.key`), is never part of a bundle and is to be deleted after
//! [`BundleKey::RETENTION_DAYS`].

use core::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

use candor_log::ids::DayStamp;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Serialize, Serializer};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const DOMAIN_VALUE: &[u8] = b"candor-support/v1/config-value";
const DOMAIN_ADDRESS: &[u8] = b"candor-support/v1/address";

/// Lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A 32-byte digest, serialized as hex.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Lower-case hex form (64 characters).
    #[must_use]
    pub fn hex(&self) -> String {
        hex(&self.0)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.hex())
    }
}

/// Kind of network address replaced by a pseudonym.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum AddressKind {
    /// An IP address (a port, if any, is dropped).
    Ip,
    /// An onion service address.
    Onion,
}

/// `ip-<HMAC8>` or `onion-<HMAC8>`: the first 8 bytes of the keyed hash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Pseudonym {
    kind: AddressKind,
    tag: [u8; 8],
}

impl Pseudonym {
    /// The text form used in a bundle.
    #[must_use]
    pub fn text(&self) -> String {
        let prefix = match self.kind {
            AddressKind::Ip => "ip",
            AddressKind::Onion => "onion",
        };
        format!("{prefix}-{}", hex(&self.tag))
    }
}

impl Serialize for Pseudonym {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.text())
    }
}

/// Recognise a whole value as an address and return its canonical form.
fn canonical_address(value: &str) -> Option<(AddressKind, String)> {
    let v = value.trim();
    if let Ok(ip) = v.parse::<IpAddr>() {
        return Some((AddressKind::Ip, ip.to_canonical().to_string()));
    }
    if let Ok(sa) = v.parse::<SocketAddr>() {
        return Some((AddressKind::Ip, sa.ip().to_canonical().to_string()));
    }
    let lower = v.to_ascii_lowercase();
    let host = lower.strip_prefix("http://").unwrap_or(&lower);
    let host = host.split(['/', ':']).next().unwrap_or(host);
    let label = host.strip_suffix(".onion")?;
    let label = label.rsplit('.').next().unwrap_or(label);
    let ok = !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then(|| (AddressKind::Onion, label.to_owned()))
}

/// The per-bundle HMAC key. Zeroized on drop; `Debug` is redacted.
pub struct BundleKey {
    key: Zeroizing<[u8; 32]>,
    created: DayStamp,
}

impl core::fmt::Debug for BundleKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BundleKey(<redacted>)")
    }
}

impl BundleKey {
    /// Days after which the operator's copy must be deleted (32 §8).
    pub const RETENTION_DAYS: u32 = 30;

    /// A fresh random key from the OS CSPRNG.
    pub fn generate(today: DayStamp) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        candor_core::fill_random(key.as_mut()).map_err(Error::Crypto)?;
        Ok(Self {
            key,
            created: today,
        })
    }

    /// Reload a stored `bundle.key`.
    #[must_use]
    pub fn from_stored(key: Zeroizing<[u8; 32]>, created: DayStamp) -> Self {
        Self { key, created }
    }

    /// The key bytes, for writing `bundle.key` only.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.key
    }

    /// The day the key was made.
    #[must_use]
    pub fn created(&self) -> DayStamp {
        self.created
    }

    /// Whether the stored key is due for deletion.
    #[must_use]
    pub fn is_expired(&self, today: DayStamp) -> bool {
        today.days().saturating_sub(self.created.days()) >= Self::RETENTION_DAYS
    }

    /// The pseudonym of an address, or `None` if `value` is not one. The
    /// operator uses this to map a pseudonym back when support asks.
    pub fn address_pseudonym(&self, value: &str) -> Result<Option<Pseudonym>> {
        let Some((kind, canonical)) = canonical_address(value) else {
            return Ok(None);
        };
        let kind_byte: &[u8] = match kind {
            AddressKind::Ip => b"ip",
            AddressKind::Onion => b"onion",
        };
        let full = self.mac(&[DOMAIN_ADDRESS, kind_byte, canonical.as_bytes()])?;
        let mut tag = [0u8; 8];
        for (t, f) in tag.iter_mut().zip(full.iter()) {
            *t = *f;
        }
        Ok(Some(Pseudonym { kind, tag }))
    }

    /// The keyed hash of a configuration value, bound to its key name.
    pub fn value_hash(&self, key_name: &str, value: &str) -> Result<Digest> {
        self.mac(&[DOMAIN_VALUE, key_name.as_bytes(), value.as_bytes()])
            .map(Digest)
    }

    /// HMAC-SHA-256 over length-prefixed parts (so part boundaries are unambiguous).
    fn mac(&self, parts: &[&[u8]]) -> Result<[u8; 32]> {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(self.key.as_ref())
            .map_err(|_| Error::Crypto(candor_core::Error::Length))?;
        for p in parts {
            let len = u64::try_from(p.len()).map_err(|_| Error::TooLarge)?;
            m.update(&len.to_be_bytes());
            m.update(p);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(m.finalize().into_bytes().as_slice());
        Ok(out)
    }
}
