// SPDX-License-Identifier: AGPL-3.0-or-later
//! A rendered and scanned bundle, the operator's approval and sealing.

use candor_core::hash::sha256;
use candor_log::AuditEvent;
use candor_log::ids::DayStamp;

use crate::builder::Origin;
use crate::container;
use crate::error::{Error, Result};
use crate::pseudonym::{BundleKey, Digest};
use crate::recipient::{Recipient, RecipientKind};

/// What the operator is asked to approve.
#[derive(Debug)]
pub struct ConfirmRequest<'a> {
    /// The full text that will be encrypted, byte for byte.
    pub preview: &'a str,
    /// Who holds the private key.
    pub recipient: RecipientKind,
    /// Fingerprint of the recipient key.
    pub recipient_fingerprint: Digest,
    /// SHA-256 over a domain tag, the recipient kind, the origin (with Desk
    /// channel membership), the fingerprint and the preview: the value a FIDO2
    /// confirmation signs, so a touch approves only this content for this key
    /// under the label shown.
    pub challenge: Digest,
}

/// The operator's answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Encrypt this content to this recipient.
    Confirmed,
    /// Do nothing.
    Declined,
}

/// Shows the preview and obtains the operator's confirmation. Implemented by
/// the CLI or Desk (FIDO2 touch, 32 §8); this crate does not verify an
/// authenticator itself.
pub trait OperatorConfirm {
    /// Ask once.
    fn confirm(&mut self, request: &ConfirmRequest<'_>) -> Decision;
}

/// The audit log refused the record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditRejected;

/// Records the SECURITY event of bundle creation. No bundle without it.
pub trait BundleAudit {
    /// Record `event`.
    fn record(&mut self, event: AuditEvent) -> core::result::Result<(), AuditRejected>;
}

/// A scanned bundle awaiting approval.
pub struct PreparedBundle {
    text: String,
    key: BundleKey,
    origin: Origin,
    day: DayStamp,
}

impl core::fmt::Debug for PreparedBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PreparedBundle(..)")
    }
}

/// The finished file and the key the operator keeps.
#[derive(Debug)]
pub struct SealedBundle {
    /// Encrypted bundle file. The operator sends it; nothing here does.
    pub file: Vec<u8>,
    /// `bundle.key`: store locally, never send, delete after 30 days.
    pub key: BundleKey,
}

impl PreparedBundle {
    pub(crate) fn new(text: String, key: BundleKey, origin: Origin, day: DayStamp) -> Self {
        Self {
            text,
            key,
            origin,
            day,
        }
    }

    /// The full plaintext.
    #[must_use]
    pub fn preview(&self) -> &str {
        &self.text
    }

    /// Confirm with the operator, encrypt to `recipient` and record the event.
    pub fn seal(
        self,
        recipient: &Recipient,
        operator: &mut dyn OperatorConfirm,
        audit: &mut dyn BundleAudit,
    ) -> Result<SealedBundle> {
        recipient.check_allowed(self.origin)?;
        let fingerprint = recipient.fingerprint();
        let request = ConfirmRequest {
            preview: &self.text,
            recipient: recipient.kind(),
            recipient_fingerprint: fingerprint,
            challenge: Digest(sha256(&[
                b"candor-support/v1/confirm",
                &[recipient.kind().tag(), self.origin.tag()],
                &fingerprint.0,
                self.text.as_bytes(),
            ])),
        };
        if operator.confirm(&request) != Decision::Confirmed {
            return Err(Error::Declined);
        }
        let file = container::seal(
            &self.text,
            recipient.public_key(),
            fingerprint,
            self.day.days(),
        )?;
        audit
            .record(AuditEvent::SupportBundleCreated {})
            .map_err(|_| Error::AuditFailed)?;
        Ok(SealedBundle {
            file,
            key: self.key,
        })
    }
}
