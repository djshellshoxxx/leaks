// SPDX-License-Identifier: AGPL-3.0-or-later
//! Case-key cache with the erasure-log-first rule (04 §9.10, 12 §4.3, ADR-047(7)).

use super::{DeskKeystore, Session};
use crate::error::{KeystoreError, Result};
use crate::format::RecordId;
use candor_core::secret::CaseKey;
use zeroize::Zeroizing;

/// An erasure log whose hash chain and K24 signature have been verified.
///
/// Implement it only on the type that the verifier returns. This crate trusts the list.
pub trait VerifiedErasureLog {
    /// Every case in the log.
    fn erased_cases(&self) -> &[[u8; 16]];
}

impl Session {
    fn cases_open(&self) -> Result<()> {
        if self.erasure_log_ok {
            Ok(())
        } else {
            Err(KeystoreError::ErasureLogUnverified)
        }
    }
}

impl DeskKeystore {
    /// Start a sync: cached cases close until [`Self::apply_erasure_log`] succeeds.
    pub fn begin_sync(&mut self) -> Result<()> {
        self.live()?.erasure_log_ok = false;
        Ok(())
    }

    /// Purge the cached keys of every erased case, then open the cache. Returns how many keys
    /// were removed; if any were, the file changed and must be stored.
    pub fn apply_erasure_log(&mut self, log: &dyn VerifiedErasureLog) -> Result<usize> {
        let s = self.live()?;
        s.erasure_log_ok = false;
        // Case ids: exact room up front and an in-place sort, so that no unwiped copy is left.
        let new = log.erased_cases();
        let room = s.erased.len().saturating_add(new.len());
        let mut erased = Zeroizing::new(Vec::with_capacity(room));
        erased.extend_from_slice(&s.erased);
        erased.extend_from_slice(new);
        erased.sort_unstable();
        erased.dedup();
        s.erased = erased.clone();
        let n = self.remove_where(|id| {
            matches!(id, RecordId::CaseKey { case_id, .. } if erased.binary_search(case_id).is_ok())
        })?;
        self.live()?.erasure_log_ok = true;
        Ok(n)
    }

    /// Cache case keys as `(case_id, version, key)` in one change.
    pub fn cache_case_keys(&mut self, keys: &[([u8; 16], u32, &CaseKey)]) -> Result<()> {
        let s = self.live()?;
        s.cases_open()?;
        if keys
            .iter()
            .any(|(case, _, _)| s.erased.binary_search(case).is_ok())
        {
            return Err(KeystoreError::CaseErased);
        }
        if keys.is_empty() {
            return Ok(());
        }
        let new = keys.iter().map(|(case_id, version, key)| {
            let id = RecordId::CaseKey {
                case_id: *case_id,
                version: *version,
            };
            (id, key.expose())
        });
        self.insert(new).map(|_| ())
    }

    /// Use a cached case key. The result is discarded if a lock arrives meanwhile.
    pub fn with_case_key<R>(
        &mut self,
        case_id: &[u8; 16],
        version: u32,
        f: impl FnOnce(&CaseKey) -> R,
    ) -> Result<R> {
        self.live()?.cases_open()?;
        let id = RecordId::CaseKey {
            case_id: *case_id,
            version,
        };
        self.with_secret(&id, |secret| Ok(f(&CaseKey::from_slice(secret)?)))
    }

    /// Remove every cached version of a case the member no longer belongs to. Allowed before
    /// the erasure log is verified, because it only deletes.
    pub fn purge_case(&mut self, case_id: &[u8; 16]) -> Result<usize> {
        self.remove_where(|id| matches!(id, RecordId::CaseKey { case_id: c, .. } if c == case_id))
    }

    /// Number of different cases in the cache, for the settings screen only (12 §4.3).
    pub fn cached_case_count(&mut self) -> Result<usize> {
        let mut n = 0usize;
        let mut last = None;
        // Ids are ordered by case, so versions of one case are adjacent.
        for id in self.live()?.records.ids() {
            if let RecordId::CaseKey { case_id, .. } = id
                && last != Some(*case_id)
            {
                n = n.saturating_add(1);
                last = Some(*case_id);
            }
        }
        Ok(n)
    }
}
