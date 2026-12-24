// SPDX-License-Identifier: AGPL-3.0-or-later
//! The scrubber's last pass (32 §8 "Canary verification"): the rendered bundle
//! is searched for planted canaries, secret values and secret-shaped text.
//! A hit aborts creation; nothing is redacted and carried on.
//!
//! The pattern detectors are a second line behind the closed schema. They are
//! heuristics and do not find every secret format (32 §11 item 6).

use std::net::Ipv6Addr;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::pseudonym::hex;

/// Shortest accepted canary: shorter needles match by chance.
const MIN_CANARY_LEN: usize = 8;
const MAX_CANARY_LEN: usize = 4096;
const MAX_CANARIES: usize = 1024;

/// What the scan found. Never carries the matched text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum HitKind {
    /// A planted canary or manifest secret, plain or hex-encoded.
    Canary,
    /// An onion address.
    Onion,
    /// An IPv4 address.
    Ipv4,
    /// An IPv6 address (or a MAC address).
    Ipv6,
    /// An `@`, as in an e-mail address.
    Email,
    /// A JSON Web Token.
    Jwt,
    /// A token, cookie or password assignment.
    Credential,
    /// A private key block.
    PrivateKey,
    /// A UUID, as used for object and case ids.
    Uuid,
    /// A long mixed-case alphanumeric run.
    HighEntropy,
}

impl HitKind {
    /// Short name for messages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Onion => "onion-address",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Email => "email",
            Self::Jwt => "jwt",
            Self::Credential => "credential",
            Self::PrivateKey => "private-key",
            Self::Uuid => "uuid",
            Self::HighEntropy => "high-entropy",
        }
    }
}

/// The instance's planted canaries and secret values. Zeroized on drop.
pub struct Canaries {
    /// Lower-cased needles: the value itself (if UTF-8) and its hex form.
    needles: Vec<Zeroizing<String>>,
}

impl core::fmt::Debug for Canaries {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Canaries(<redacted>)")
    }
}

impl Canaries {
    /// At least one canary is required: an empty list means the install-time
    /// canaries were not loaded, and the bundle is refused.
    pub fn new<I, B>(values: I) -> Result<Self>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let mut needles = Vec::new();
        let mut count = 0usize;
        for value in values {
            let value = value.as_ref();
            count = count.saturating_add(1);
            if count > MAX_CANARIES || value.len() < MIN_CANARY_LEN || value.len() > MAX_CANARY_LEN
            {
                return Err(Error::Canaries);
            }
            if let Ok(s) = core::str::from_utf8(value) {
                needles.push(Zeroizing::new(s.to_ascii_lowercase()));
            }
            needles.push(Zeroizing::new(hex(value)));
        }
        if count == 0 {
            return Err(Error::Canaries);
        }
        Ok(Self { needles })
    }

    /// Scan `text`; `Err` names the first kind found.
    pub fn scan(&self, text: &str) -> core::result::Result<(), HitKind> {
        let lower = Zeroizing::new(text.to_ascii_lowercase());
        if self.needles.iter().any(|n| lower.contains(n.as_str())) {
            return Err(HitKind::Canary);
        }
        scan_patterns(text)
    }
}

/// Maximal runs of characters accepted by `member`.
fn runs(text: &str, member: fn(char) -> bool) -> impl Iterator<Item = &str> {
    text.split(move |c: char| !member(c))
        .filter(|r| !r.is_empty())
}

fn has_onion(lower: &str) -> bool {
    // `.onion` not continued, so check names such as `tor.onion_published` pass.
    let suffixed = lower.match_indices(".onion").any(|(i, m)| {
        lower
            .get(i.saturating_add(m.len())..)
            .and_then(|rest| rest.chars().next())
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    });
    // A bare v3 label: 56 base32 characters ending in the version nibble `d`,
    // with a letter past `f` so that a hex digest does not qualify.
    suffixed
        || runs(lower, |c| c.is_ascii_alphanumeric()).any(|r| {
            r.len() == 56
                && r.ends_with('d')
                && r.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
                && r.bytes().any(|b| b > b'f')
        })
}

fn has_ipv4(text: &str) -> bool {
    runs(text, |c| c.is_ascii_digit() || c == '.').any(|run| {
        let mut octets = 0usize;
        run.split('.').any(|part| {
            let ok = !part.is_empty() && part.len() <= 3 && part.parse::<u8>().is_ok();
            octets = if ok { octets.saturating_add(1) } else { 0 };
            octets >= 4
        })
    })
}

fn has_ipv6(lower: &str) -> bool {
    runs(lower, |c| c.is_ascii_hexdigit() || c == ':' || c == '.').any(|run| {
        let colons = run.matches(':').count();
        let compressed = run.contains("::") && run.chars().any(|c| c.is_ascii_hexdigit());
        compressed || colons >= 5 || (colons >= 2 && run.parse::<Ipv6Addr>().is_ok())
    })
}

fn has_uuid(lower: &str) -> bool {
    runs(lower, |c| c.is_ascii_hexdigit() || c == '-').any(|run| {
        let parts: Vec<&str> = run.split('-').collect();
        parts.windows(5).any(|w| match w {
            [a, b, c, d, e] => {
                a.len() >= 8 && b.len() == 4 && c.len() == 4 && d.len() == 4 && e.len() >= 12
            }
            _ => false,
        })
    })
}

fn has_jwt(text: &str) -> bool {
    runs(text, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
    })
    .any(|r| {
        r.find("eyJ")
            .and_then(|i| r.get(i..))
            .is_some_and(|t| t.len() >= 16 && t.contains('.'))
    })
}

fn has_high_entropy(text: &str) -> bool {
    runs(text, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '=')
    })
    .any(|r| {
        r.len() >= 32
            && r.bytes().any(|b| b.is_ascii_uppercase())
            && r.bytes().any(|b| b.is_ascii_lowercase())
            && r.bytes().any(|b| b.is_ascii_digit())
    })
}

const CREDENTIAL_MARKS: &[&str] = &[
    "bearer ",
    "set-cookie",
    "cookie:",
    "cookie=",
    "authorization:",
    "session=",
    "token=",
    "token:",
    "password=",
    "password:",
    "passphrase=",
    "passphrase:",
    "secret=",
    "secret:",
];

/// The pattern detectors alone.
pub fn scan_patterns(text: &str) -> core::result::Result<(), HitKind> {
    let lower = Zeroizing::new(text.to_ascii_lowercase());
    let checks: [(HitKind, bool); 9] = [
        (
            HitKind::PrivateKey,
            lower.contains("-----begin") || lower.contains("age-secret-key-"),
        ),
        (HitKind::Email, text.contains('@')),
        (HitKind::Onion, has_onion(&lower)),
        (HitKind::Ipv4, has_ipv4(text)),
        (HitKind::Ipv6, has_ipv6(&lower)),
        (HitKind::Jwt, has_jwt(text)),
        (
            HitKind::Credential,
            CREDENTIAL_MARKS.iter().any(|m| lower.contains(m)),
        ),
        (HitKind::Uuid, has_uuid(&lower)),
        (HitKind::HighEntropy, has_high_entropy(text)),
    ];
    match checks.iter().find(|(_, hit)| *hit) {
        Some((kind, _)) => Err(*kind),
        None => Ok(()),
    }
}
