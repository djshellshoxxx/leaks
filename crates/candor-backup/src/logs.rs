// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signed logs that a restore applies before anything is served: the erasure log
//! (ADR-044(4)) and the intake deletion list (ADR-047(9)).
//!
//! The formats and signatures belong to candor-ekv, candor-log and candor-intake-store.
//! This module only takes their verified entries, joins several copies into one list and
//! refuses contradictions, gaps and truncation.

use crate::error::{Error, Refusal, Result, SourceError};
use crate::ids::Day;
use std::collections::BTreeMap;

/// Opaque reference to a case as the erasure log names it (a hash, never a case id).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CaseRef(pub [u8; 32]);

impl core::fmt::Debug for CaseRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CaseRef(<redacted>)")
    }
}

/// What a deletion-list entry refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeletionKind {
    /// Source account.
    Account,
    /// Mailbox.
    Mailbox,
    /// Reply.
    Reply,
}

/// One entry of the intake deletion list.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeletionRef {
    /// Kind.
    pub kind: DeletionKind,
    /// Keyed hash from the list.
    pub hash: [u8; 32],
}

impl core::fmt::Debug for DeletionRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeletionRef(<redacted>)")
    }
}

/// One verified list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogEntry<T> {
    /// Chain hash of the entry as defined by the list format.
    pub hash: [u8; 32],
    /// Day of the entry.
    pub day: Day,
    /// What was erased or deleted.
    pub item: T,
}

/// A contiguous, verified part of a signed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLog<T> {
    /// Position of the first entry; larger than 0 after pruning.
    pub first: u64,
    /// Signed statement up to which day entries were pruned.
    pub pruned_through: Option<Day>,
    /// Entries in order.
    pub entries: Vec<LogEntry<T>>,
}

/// Verifies the serialized list: pinned signature key, hash chain and order. It returns
/// [`SourceError::Unverifiable`] for a truncated, reordered or unsigned list.
pub trait LogVerifier<T> {
    /// Verify and parse.
    fn verify(&self, bytes: &[u8]) -> core::result::Result<VerifiedLog<T>, SourceError>;
}

/// Length and head hash of a list, known from a witness-cosigned audit checkpoint and not
/// from the restored set (35 §7 B3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogWitness {
    /// Number of entries ever written.
    pub entries: u64,
    /// Chain hash of the last of them; ignored when `entries` is 0.
    pub head: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum LogName {
    Erasure,
    Deletion,
}

/// Several copies of one list joined into one.
#[derive(Debug, Clone)]
pub(crate) struct MergedLog<T> {
    entries: BTreeMap<u64, LogEntry<T>>,
    pruned_through: Option<Day>,
}

impl<T: Copy + PartialEq> MergedLog<T> {
    pub(crate) fn merge(name: LogName, copies: Vec<VerifiedLog<T>>) -> Result<Self> {
        let inconsistent = || -> Error {
            match name {
                LogName::Erasure => Refusal::ErasureLogInconsistent,
                LogName::Deletion => Refusal::DeletionListInconsistent,
            }
            .into()
        };
        let mut me = Self {
            entries: BTreeMap::new(),
            pruned_through: None,
        };
        let mut lowest: Option<(u64, Option<Day>)> = None;
        for c in copies {
            if lowest.is_none_or(|(f, _)| c.first < f) {
                lowest = Some((c.first, c.pruned_through));
            }
            for (i, e) in (c.first..).zip(c.entries) {
                // The same position must hold the same entry in every copy.
                if me.entries.insert(i, e).is_some_and(|old| old != e) {
                    return Err(inconsistent());
                }
            }
        }
        let (first, pruned) = lowest.unwrap_or((0, None));
        if !me
            .entries
            .keys()
            .copied()
            .eq((first..).take(me.entries.len()))
        {
            return Err(inconsistent());
        }
        if first > 0 {
            if pruned.is_none() {
                return Err(inconsistent());
            }
            me.pruned_through = pruned;
        }
        Ok(me)
    }

    /// The list reaches the witnessed head, so it was not cut off at the end.
    pub(crate) fn reaches(&self, w: &LogWitness) -> bool {
        match w.entries.checked_sub(1) {
            None => true,
            Some(last) => self.entries.get(&last).is_some_and(|e| e.hash == w.head),
        }
    }

    /// Everything erased since `day` is still listed.
    pub(crate) fn covers_since(&self, day: Day) -> bool {
        self.pruned_through.is_none_or(|p| p < day)
    }

    pub(crate) fn items(&self) -> Vec<T> {
        self.entries.values().map(|e| e.item).collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn log(first: u64, ids: &[u8]) -> VerifiedLog<u8> {
        VerifiedLog {
            first,
            pruned_through: (first > 0).then_some(Day(10)),
            entries: ids
                .iter()
                .map(|i| LogEntry {
                    hash: [*i; 32],
                    day: Day(20),
                    item: *i,
                })
                .collect(),
        }
    }

    #[test]
    fn copies_are_joined() {
        let m = MergedLog::merge(LogName::Erasure, vec![log(0, &[1, 2]), log(0, &[1, 2, 3])]);
        let m = m.unwrap();
        assert_eq!(m.items(), [1, 2, 3]);
        assert!(m.reaches(&LogWitness {
            entries: 3,
            head: [3; 32]
        }));
        assert!(
            !m.reaches(&LogWitness {
                entries: 4,
                head: [4; 32]
            }),
            "truncated"
        );
        assert!(
            !m.reaches(&LogWitness {
                entries: 3,
                head: [9; 32]
            }),
            "forked"
        );
        assert!(m.reaches(&LogWitness {
            entries: 0,
            head: [0; 32]
        }));
        let m = MergedLog::merge(LogName::Erasure, vec![log(1, &[2, 3]), log(0, &[1, 2])]);
        assert_eq!(m.unwrap().items(), [1, 2, 3]);
    }

    #[test]
    fn contradictions_and_gaps_are_refused() {
        for copies in [
            vec![log(0, &[1, 2]), log(0, &[1, 9])],
            vec![log(0, &[1]), log(2, &[3])],
        ] {
            assert_eq!(
                MergedLog::merge(LogName::Deletion, copies).err(),
                Some(Refusal::DeletionListInconsistent.into())
            );
        }
        let mut unexplained = log(3, &[4]);
        unexplained.pruned_through = None;
        assert!(MergedLog::merge(LogName::Erasure, vec![unexplained]).is_err());
    }

    #[test]
    fn pruning_must_predate_the_restored_set() {
        let m = MergedLog::merge(LogName::Erasure, vec![log(5, &[6])]).unwrap();
        assert!(m.covers_since(Day(11)));
        assert!(!m.covers_since(Day(10)));
    }
}
