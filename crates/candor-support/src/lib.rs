// SPDX-License-Identifier: AGPL-3.0-or-later
//! `candor-support` — the support bundle builder (`specs/32-OPERATIONS.md` §8,
//! OPS-008, LOG-019, IMP-RM5-017).
//!
//! Order of operations, enforced by the types:
//! [`BundleBuilder`] (allow-list intake) → [`BundleBuilder::finish`] (render and
//! canary/secret-pattern scan; any hit aborts) → [`PreparedBundle::preview`] →
//! [`PreparedBundle::seal`] (operator confirmation, encryption to one recipient,
//! audit record). There is no other way to obtain bundle bytes.
//!
//! The schema holds no caller-supplied text: every string in a bundle is a
//! `'static` name from a closed table, or a hash, pseudonym or hour computed
//! here. The crate opens no file and no socket; nothing is ever uploaded.
//!
//! Module map:
//! * [`config`] / [`selftest`] / [`events`] — the closed input vocabularies
//! * [`pseudonym`] — per-bundle key, value hashes, address pseudonyms
//! * [`scan`] — the scrubber's final detector pass
//! * [`builder`] → [`prepared`] → [`container`] — assembly, approval, sealing

pub mod builder;
pub mod config;
pub mod container;
mod error;
pub mod events;
pub mod prepared;
pub mod pseudonym;
pub mod recipient;
pub mod scan;
mod schema;
pub mod selftest;

pub use builder::{BundleBuilder, Inclusion, Options, Origin, PlatformResult};
pub use config::{ConfigKey, RuleId};
pub use container::open_bundle;
pub use error::{Error, Result};
pub use prepared::{
    AuditRejected, BundleAudit, ConfirmRequest, Decision, OperatorConfirm, PreparedBundle,
    SealedBundle,
};
pub use pseudonym::{BundleKey, Digest};
pub use recipient::{Recipient, RecipientKind};
pub use scan::{Canaries, HitKind};
pub use selftest::{CheckDetail, CheckId, CheckStatus, SelfTestRecord};
