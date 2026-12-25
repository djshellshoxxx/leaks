// SPDX-License-Identifier: AGPL-3.0-or-later
//! Errors. No variant carries input data, so an error can be shown or logged
//! without repeating the secret that caused it.

use core::fmt;

use crate::scan::HitKind;

/// Why a bundle was not produced. Every error means: no output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The scan of the rendered bundle found a canary or secret pattern.
    ScanHit(HitKind),
    /// The canary list is empty, or an entry is too short or too long.
    Canaries,
    /// An input or the bundle exceeds a fixed bound.
    TooLarge,
    /// This recipient may not receive this bundle (RVW-C-13).
    RecipientNotAllowed,
    /// The operator did not confirm the preview.
    Declined,
    /// The creation event could not be recorded.
    AuditFailed,
    /// A sealed bundle file is malformed.
    Malformed,
    /// A cryptographic operation failed.
    Crypto(candor_core::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScanHit(kind) => write!(f, "bundle aborted: scan hit ({})", kind.name()),
            Self::Canaries => f.write_str("canary list missing or invalid"),
            Self::TooLarge => f.write_str("bundle limit exceeded"),
            Self::RecipientNotAllowed => f.write_str("recipient not allowed for this bundle"),
            Self::Declined => f.write_str("operator declined"),
            Self::AuditFailed => f.write_str("bundle creation could not be audited"),
            Self::Malformed => f.write_str("malformed bundle file"),
            Self::Crypto(e) => write!(f, "crypto: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<candor_core::Error> for Error {
    fn from(e: candor_core::Error) -> Self {
        Self::Crypto(e)
    }
}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;
