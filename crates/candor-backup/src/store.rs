// SPDX-License-Identifier: AGPL-3.0-or-later
//! Object-store contracts. The producer side can only add objects; there is no delete,
//! overwrite or retention call to misuse (BAK-005, IMP-RM5-014). The verifier and restore
//! side can only read.

use crate::error::StoreError;
use crate::ids::{Day, ObjectName};

/// Where a store lives (19 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreTier {
    /// T1 or T3: an online store with Object Lock in compliance mode.
    OnlineWorm,
    /// T2: removable media that are offline except while they are written.
    Offline,
}

/// Put-only access with Object Lock semantics.
///
/// Adapter contract:
/// * `put_new` creates the object or fails; it never replaces one. On S3 this is a
///   conditional PUT (`If-None-Match: *`).
/// * On [`StoreTier::OnlineWorm`] the object is locked in *compliance* mode until the end
///   of `retain_until`; if the lock cannot be set the call fails.
/// * `Ok` means the object is durable.
/// * The credential allows object creation only and lives at most 24 hours.
pub trait PutOnlyStore {
    /// The kind of store.
    fn tier(&self) -> StoreTier;
    /// Create one object.
    fn put_new(
        &mut self,
        name: &ObjectName,
        body: &[u8],
        retain_until: Day,
    ) -> Result<(), StoreError>;
}

/// Retention lock of a stored object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectLock {
    /// Last day of the lock.
    pub retain_until: Day,
    /// Compliance mode (nobody can shorten it), as opposed to governance mode.
    pub compliance: bool,
}

/// One entry of a store listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Name as stored; may be hostile.
    pub name: String,
    /// Size in bytes.
    pub len: u64,
    /// Number of versions under this name. More than one means somebody wrote over it.
    pub versions: u32,
    /// Retention lock, if any.
    pub lock: Option<ObjectLock>,
}

/// Read-only access for the verifier and the restore engine.
pub trait ReadOnlyStore {
    /// List every object, including names this crate did not create.
    fn list(&self) -> Result<Vec<ObjectInfo>, StoreError>;
    /// Read the *first* version of an object. The adapter refuses with
    /// [`StoreError::TooLarge`] before it buffers more than `max_len` bytes.
    fn get(&self, name: &ObjectName, max_len: u64) -> Result<Vec<u8>, StoreError>;
}
