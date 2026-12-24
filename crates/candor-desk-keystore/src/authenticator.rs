// SPDX-License-Identifier: AGPL-3.0-or-later
//! Authenticators that produce the wrapping secret K10 (04 §9.4, ADR-007, ADR-044(2)).
//!
//! Hardware drivers (FIDO2, PIV, TPM: RM4-11) implement [`Authenticator`] elsewhere. This crate
//! ships only the CE passphrase fallback, which always carries a visible warning.

use crate::error::{AuthenticatorError, KeystoreError, Result};
use candor_core::passphrase::normalize;
use candor_core::secret::{AeadKey, Secret32};
use zeroize::Zeroizing;

/// Longest credential blob (FIDO2 credential id, PIV certificate id, TPM sealed object).
pub const MAX_CREDENTIAL_LEN: usize = 2048;

/// Shortest accepted fallback passphrase, in characters after normalization.
pub const MIN_PASSPHRASE_CHARS: usize = 20;

/// Kind of authenticator behind a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthenticatorKind {
    /// FIDO2 `hmac-secret` / WebAuthn PRF with user verification.
    Fido2Prf = 1,
    /// PIV smart card key with PIN.
    PivPin = 2,
    /// TPM 2.0 sealed object with PIN and PCR policy.
    TpmPin = 3,
    /// CE only: passphrase stretched in software. Always shown as weaker.
    SoftwarePassphrase = 0x80,
}

impl AuthenticatorKind {
    /// `true` when the secret is bound to hardware.
    #[must_use]
    pub fn is_hardware(self) -> bool {
        self != Self::SoftwarePassphrase
    }

    pub(crate) fn from_wire(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Fido2Prf),
            2 => Some(Self::PivPin),
            3 => Some(Self::TpmPin),
            0x80 => Some(Self::SoftwarePassphrase),
            _ => None,
        }
    }
}

/// How well the keystore is protected at rest. The Desk must show [`Protection::warning`]
/// for as long as it returns text (IMP-RM4 §4.3, KEY-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Protection {
    /// Every slot is hardware-bound.
    Hardware,
    /// At least one slot is the software fallback, whichever slot was used to unlock.
    SoftwareFallback,
}

impl Protection {
    /// Persistent badge text, if one must be shown.
    #[must_use]
    pub fn warning(self) -> Option<&'static str> {
        match self {
            Self::Hardware => None,
            Self::SoftwareFallback => Some("Weaker protection"),
        }
    }
}

/// Which authenticators the deployment accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackPolicy {
    /// Hardware only (EE, GOV, and CE roles that may not use the fallback).
    HardwareOnly,
    /// CE with the approved, warned-about passphrase fallback (15 §4.1).
    AllowSoftwareFallback,
}

/// The values stored in a slot that an authenticator needs to reproduce its secret.
#[derive(Debug, Clone, Copy)]
pub struct SlotChallenge<'a> {
    /// Random per-slot salt (the `hmac-secret` salt).
    pub salt: &'a [u8; 32],
    /// Opaque credential blob. It comes from an unauthenticated file: a driver parses it
    /// as hostile input.
    pub credential: &'a [u8],
}

/// A device or method that yields K10 for one slot.
pub trait Authenticator {
    /// Kind of this authenticator.
    fn kind(&self) -> AuthenticatorKind;

    /// Credential blob to store at enrolment (1 to [`MAX_CREDENTIAL_LEN`] bytes, except that
    /// the software fallback has none).
    fn credential(&self) -> &[u8];

    /// Produce the 32-byte secret K10 for `challenge`. The same challenge must always give the
    /// same secret. Hardware drivers must require user verification.
    fn wrapping_secret(
        &mut self,
        challenge: &SlotChallenge<'_>,
    ) -> core::result::Result<Secret32, AuthenticatorError>;
}

/// Key derivations the keystore needs from `candor-core`.
///
/// `candor-core` 0.1.0 has the labels but no public function for either derivation, and only
/// `candor-core` may call primitives (04 §23.5). Until it does, this trait has **no production
/// implementation**; see SPEC-NOTES, "Blocked on candor-core".
pub trait DeskKdf {
    /// `HKDF(IKM = K10, salt = device_id, info = DESK_KEYSTORE_SLOT, L = 32)` (04 §10).
    fn slot_key(&self, k10: &Secret32, device_id: &[u8; 16]) -> candor_core::Result<AeadKey>;

    /// Argon2id, m = 256 MiB, t = 3, p = 4, 32 bytes (04 §4.1, staff software fallback).
    fn stretch_passphrase(
        &self,
        passphrase: &str,
        salt: &[u8; 32],
    ) -> candor_core::Result<Secret32>;
}

/// The CE software fallback (ADR-007). Holds the typed passphrase only until it is dropped.
pub struct SoftwareFallback<'k> {
    passphrase: Zeroizing<String>,
    kdf: &'k dyn DeskKdf,
}

impl core::fmt::Debug for SoftwareFallback<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SoftwareFallback(<redacted>)")
    }
}

impl<'k> SoftwareFallback<'k> {
    /// Wrap a passphrase typed by the user. Normalization is that of `candor-core`.
    pub fn new(passphrase: &str, kdf: &'k dyn DeskKdf) -> Result<Self> {
        let passphrase = normalize(passphrase)?;
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(KeystoreError::WeakPassphrase);
        }
        Ok(Self { passphrase, kdf })
    }
}

impl Authenticator for SoftwareFallback<'_> {
    fn kind(&self) -> AuthenticatorKind {
        AuthenticatorKind::SoftwarePassphrase
    }

    fn credential(&self) -> &[u8] {
        &[]
    }

    fn wrapping_secret(
        &mut self,
        challenge: &SlotChallenge<'_>,
    ) -> core::result::Result<Secret32, AuthenticatorError> {
        self.kdf
            .stretch_passphrase(&self.passphrase, challenge.salt)
            .map_err(|_| AuthenticatorError::Device)
    }
}

/// The authenticators a keystore is sealed to.
pub enum Enrolment<'a, 'b> {
    /// Two or more different hardware authenticators: primary and stored backup (KEY-067).
    Hardware(&'a mut [&'b mut dyn Authenticator]),
    /// CE only, when no hardware token is available.
    SoftwareFallback(&'a mut dyn Authenticator),
    /// Re-enrolment only: the single token left after another was lost or compromised
    /// (15 §4.2 item 5). It must already be enrolled. The keystore reports
    /// `needs_authenticator` until fixed.
    RemainingAfterLoss(&'a mut dyn Authenticator),
}

impl core::fmt::Debug for Enrolment<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Hardware(_) => "Enrolment::Hardware",
            Self::SoftwareFallback(_) => "Enrolment::SoftwareFallback",
            Self::RemainingAfterLoss(_) => "Enrolment::RemainingAfterLoss",
        })
    }
}
