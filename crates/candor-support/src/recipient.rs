// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one key a bundle is encrypted to (CFG `support.bundle.recipient`).

use candor_core::Suite;
use candor_core::hash::sha256;
use candor_core::kem::KemPublicKey;

use crate::builder::Origin;
use crate::error::{Error, Result};
use crate::pseudonym::Digest;

/// Who holds the private key.
///
/// This label is declared by the caller and decides the RVW-C-13 rule. The
/// caller SHALL take it, together with the key, from the trusted configuration
/// (`support.bundle.recipient`), never from a key file or anything the
/// recipient supplies: the crate cannot tell a mislabelled key apart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecipientKind {
    /// The vendor.
    Vendor,
    /// An internal support or helpdesk team.
    InternalSupport,
    /// An OVERSIGHT-designated key.
    Oversight,
}

impl RecipientKind {
    /// Fixed-width tag bound into the confirmation challenge.
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Vendor => 0,
            Self::InternalSupport => 1,
            Self::Oversight => 2,
        }
    }
}

/// A recipient public key.
#[derive(Debug)]
pub struct Recipient {
    kind: RecipientKind,
    public_key: KemPublicKey,
    fingerprint: Digest,
}

impl Recipient {
    /// Parse and validate an X-Wing public key.
    pub fn new(kind: RecipientKind, public_key: &[u8]) -> Result<Self> {
        Ok(Self {
            kind,
            public_key: KemPublicKey::from_bytes(Suite::CandorStd1, public_key)?,
            fingerprint: Digest(sha256(&[public_key])),
        })
    }

    /// Kind.
    #[must_use]
    pub fn kind(&self) -> RecipientKind {
        self.kind
    }

    /// SHA-256 of the public key bytes, shown to the operator for confirmation.
    #[must_use]
    pub fn fingerprint(&self) -> Digest {
        self.fingerprint
    }

    pub(crate) fn public_key(&self) -> &KemPublicKey {
        &self.public_key
    }

    /// RVW-C-13: a Desk bundle of an INDEPENDENT-channel member never goes to
    /// the corporate helpdesk.
    pub(crate) fn check_allowed(&self, origin: Origin) -> Result<()> {
        match (origin, self.kind) {
            (
                Origin::Desk {
                    independent_channel_member: true,
                },
                RecipientKind::InternalSupport,
            ) => Err(Error::RecipientNotAllowed),
            _ => Ok(()),
        }
    }
}
