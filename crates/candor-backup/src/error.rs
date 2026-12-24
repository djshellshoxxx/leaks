// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types. Messages are static: no key material, item names, case references or
//! store-supplied bytes ever reach an error string.

use core::fmt;

/// Failure of an object-store adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The object already exists; put-only stores never overwrite.
    AlreadyExists,
    /// No such object.
    NotFound,
    /// The credential does not allow the operation.
    Denied,
    /// The object is larger than the caller's bound.
    TooLarge,
    /// Transport or medium failure.
    Unavailable,
}

/// Failure of an external source or a restore target (database, vault, audit, holds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceError {
    /// The source cannot be reached or has no data.
    Unavailable,
    /// The data did not verify (signature, chain, order).
    Unverifiable,
    /// The operation failed.
    Failed,
}

/// Why a set, an anchor or a whole restore was refused. Every variant is fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The set has no valid commit record or an object of it is absent.
    IncompleteSet,
    /// A set the anchors list is not in the store.
    MissingSet,
    /// Signature does not verify under the pinned key.
    BadSignature,
    /// The commit record names a chain that is not pinned.
    UnpinnedChain,
    /// Header, manifest or segment does not match its signed hash.
    ContentMismatch,
    /// The hash chain is broken before this set.
    ChainBroken,
    /// Two different validly signed records claim the same chain position.
    ChainFork,
    /// The set differs from what the anchors recorded for its position.
    AnchorMismatch,
    /// An anchor is not signed by the pinned anchor key or does not parse.
    AnchorForged,
    /// The anchor sequence has a gap, a wrong link or two versions of one position.
    AnchorChainBroken,
    /// The newest anchor is older than the independently witnessed one.
    AnchorRollback,
    /// The set is not covered by an anchor yet.
    NotAnchored,
    /// The manifest contradicts the pinned chain or the signed record.
    WrongSetType,
    /// The set is wrapped to the wrong class of backup key.
    WrongKeyClass,
    /// The anchors do not prove that the set was created before the declared compromise
    /// day.
    AfterCompromise,
    /// The creation day in the manifest contradicts the anchors.
    WrongDay,
    /// The set is past its hard retention limit.
    Expired,
    /// No set matches the selection.
    NoMatchingSet,
    /// WAL bundles are not contiguous.
    WalGap,
    /// No verifiable erasure log, or none that reaches the witnessed head.
    ErasureLogUnavailable,
    /// Erasure logs contradict each other or have a gap.
    ErasureLogInconsistent,
    /// No verifiable intake deletion list, or none that reaches the witnessed head.
    DeletionListUnavailable,
    /// Deletion lists contradict each other or have a gap.
    DeletionListInconsistent,
    /// The Z-CORE replica of the deletion list was not supplied.
    ReplicaUnavailable,
    /// After applying the erasure log an erased case is still readable.
    ErasureNotEffective,
    /// After applying the deletion list a deleted entry is still present.
    DeletionNotEffective,
    /// After applying the holds a held case is not marked held.
    HoldNotEffective,
    /// The target did not keep the merged erasure log or deletion list.
    LogNotKept,
    /// The target already serves data or holds an unknown state.
    TargetNotEmpty,
    /// A restore started on this target and did not finish.
    RestoreIncomplete,
    /// The store was neither restored nor opened as a first install.
    NeverOpened,
}

/// All errors of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Cryptographic failure from candor-core.
    Crypto(candor_core::Error),
    /// Input is not valid `candor-backup/1`.
    Malformed(&'static str),
    /// The caller broke a rule of the format or of 19-BACKUPS-DR.
    Policy(&'static str),
    /// A size, count or time limit was exceeded.
    Limit(&'static str),
    /// Verification refused the set or the restore.
    Refused(Refusal),
    /// Object store failure.
    Store(StoreError),
    /// External source, state store or restore target failure.
    Source(SourceError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "crypto: {e}"),
            Self::Malformed(what) => write!(f, "malformed backup data: {what}"),
            Self::Policy(what) => write!(f, "backup policy: {what}"),
            Self::Limit(what) => write!(f, "backup limit: {what}"),
            Self::Refused(r) => write!(f, "refused: {r:?}"),
            Self::Store(e) => write!(f, "object store: {e:?}"),
            Self::Source(e) => write!(f, "source or target: {e:?}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<candor_core::Error> for Error {
    fn from(e: candor_core::Error) -> Self {
        Self::Crypto(e)
    }
}
impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}
impl From<SourceError> for Error {
    fn from(e: SourceError) -> Self {
        Self::Source(e)
    }
}
impl From<Refusal> for Error {
    fn from(e: Refusal) -> Self {
        Self::Refused(e)
    }
}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;
