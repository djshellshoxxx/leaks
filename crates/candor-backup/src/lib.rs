// SPDX-License-Identifier: AGPL-3.0-or-later
//! `candor-backup`: backup sets, manifest chain, anchors, structural verification and the
//! fail-closed restore engine (C-27; specs/19-BACKUPS-DR.md, IMPL-RM5 S8).
//!
//! * Producers ([`producer`], [`anchor`]) hold public backup keys and a put-only store.
//! * The verifier ([`structural`], RT-0) holds a read-only store and no key.
//! * The restore engine ([`restore`]) is the only code that takes a backup private key,
//!   from an offline ceremony, and the only code that can release a restored store.
//!
//! All cryptography comes from candor-core. See README.md for the format, the integration
//! contracts and the known limits.

pub mod anchor;
mod catalog;
mod codec;
mod error;
pub mod frame;
mod header;
pub mod ids;
pub mod link;
pub mod logs;
pub mod manifest;
mod open;
pub mod padding;
pub mod policy;
pub mod producer;
pub mod recipient;
pub mod restore;
pub mod store;
pub mod structural;
pub mod trust;

#[cfg(test)]
mod tests;

pub use error::{Error, Refusal, Result, SourceError, StoreError};
