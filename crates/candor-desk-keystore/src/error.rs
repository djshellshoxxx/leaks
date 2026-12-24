// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error type. Messages are static: no ids, sizes, key material or file content (ADR-016).

use core::fmt;

/// Failure reported by an [`Authenticator`](crate::Authenticator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticatorError {
    /// The token is absent or was removed.
    NotPresent,
    /// The user cancelled or the token timed out.
    Cancelled,
    /// User verification (PIN, biometric) failed.
    UserVerification,
    /// The token does not know this credential.
    UnknownCredential,
    /// The token failed or returned unusable output.
    Device,
}

/// All errors of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeystoreError {
    /// The keystore file is not a well-formed container.
    Malformed(&'static str),
    /// Input is larger than the format allows.
    TooLarge,
    /// The keystore is locked.
    Locked,
    /// A lock event arrived while a key was in use; the result was discarded.
    LockedDuringUse,
    /// Wrong authenticator, wrong user or device, or a damaged slot (deliberately one error).
    UnlockFailed,
    /// The file opened but its content does not match its authenticated index.
    Integrity,
    /// The file is older than, or diverges from, the last one known to this device.
    Rollback,
    /// The authenticator failed.
    Authenticator(AuthenticatorError),
    /// No such authenticator slot, or its kind differs from the presented authenticator.
    NoSuchSlot,
    /// Policy forbids the software fallback (it is CE only, ADR-007).
    FallbackNotAllowed,
    /// The authenticators do not satisfy the enrolment rule (KEY-067).
    EnrolmentRule,
    /// The fallback passphrase is too short.
    WeakPassphrase,
    /// `DESK_IDLE_LOCK` is outside the allowed range.
    IdleTimeoutRange,
    /// No such record.
    NotFound,
    /// The record already exists.
    AlreadyExists,
    /// The keystore holds the maximum number of records or generations.
    Full,
    /// Cached cases stay closed until the erasure log is verified (ADR-047(7)).
    ErasureLogUnverified,
    /// The case is listed in the verified erasure log.
    CaseErased,
    /// Device custody forbids intake keys for this channel (ADR-043).
    CustodyBlocked,
    /// A cryptographic operation failed.
    Crypto(candor_core::Error),
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed(what) => return write!(f, "malformed keystore: {what}"),
            Self::Crypto(e) => return write!(f, "cryptographic failure: {e}"),
            Self::TooLarge => "keystore too large",
            Self::Locked => "keystore is locked",
            Self::LockedDuringUse => "keystore was locked during the operation",
            Self::UnlockFailed => "keystore could not be unlocked",
            Self::Integrity => "keystore content failed verification",
            Self::Rollback => "keystore is older than the last known version",
            Self::Authenticator(_) => "authenticator failed",
            Self::NoSuchSlot => "no matching authenticator slot",
            Self::FallbackNotAllowed => "software fallback is not allowed by policy",
            Self::EnrolmentRule => "authenticators do not satisfy the enrolment rule",
            Self::WeakPassphrase => "passphrase is too short",
            Self::IdleTimeoutRange => "idle lock time is out of range",
            Self::NotFound => "no such keystore record",
            Self::AlreadyExists => "keystore record already exists",
            Self::Full => "keystore is full",
            Self::ErasureLogUnverified => "the deletion record has not been checked",
            Self::CaseErased => "the case is listed in the deletion record",
            Self::CustodyBlocked => "device custody does not permit this channel",
        })
    }
}

impl std::error::Error for KeystoreError {}

impl From<candor_core::Error> for KeystoreError {
    fn from(e: candor_core::Error) -> Self {
        Self::Crypto(e)
    }
}

impl From<AuthenticatorError> for KeystoreError {
    fn from(e: AuthenticatorError) -> Self {
        Self::Authenticator(e)
    }
}

/// Result alias.
pub type Result<T> = core::result::Result<T, KeystoreError>;
