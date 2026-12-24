// SPDX-License-Identifier: AGPL-3.0-or-later
//! The per-locale release gate (I18N-005, IMP-RM6-002): a locale is enabled only if it has no
//! lint error, every Tier-0 string is translated with a current approval, and at least 95 %
//! of all strings are translated.

use std::collections::BTreeMap;

use crate::catalog::{Catalog, Class};
use crate::manifest::{Approval, source_hash, translation_hash, verify};
use crate::report::{LocaleStatus, Reason, Report, Severity};

const MIN_COVERAGE_PERCENT: usize = 95;

/// Evaluates the gate of `locale`. `report` holds that locale's lint findings and receives
/// the stale and orphan approval warnings.
pub(crate) fn evaluate(
    locale: &str,
    source: &Catalog,
    translated: &Catalog,
    approvals: &BTreeMap<String, Approval>,
    source_broken: bool,
    report: &mut Report,
) -> LocaleStatus {
    let mut reasons = Vec::new();
    let mut fallback_keys = Vec::new();
    let mut total = 0usize;
    let mut present = 0usize;
    if source_broken || report.has_at_least(Severity::Error) {
        reasons.push(Reason::LintErrors);
    }
    for key in source.entries.keys().filter(|k| !k.starts_with('-')) {
        total = total.saturating_add(1);
        let review = source.review(key);
        let translation = translated.entries.get(key);
        let approval = approvals.get(key);
        let state = translation.map(|_| {
            verify(
                approval,
                review,
                &source_hash(source, key),
                &translation_hash(locale, translated, key),
            )
        });
        if translation.is_some() {
            present = present.saturating_add(1);
        }
        match (review.class, state) {
            (Class::Tier0, None) => reasons.push(Reason::Tier0Missing(key.clone())),
            (Class::Tier0, Some(Err(why))) => {
                reasons.push(Reason::Tier0NotApproved(key.clone(), why));
            }
            (Class::Critical | Class::Legal, None | Some(Err(_))) => {
                fallback_keys.push(key.clone());
            }
            _ => {}
        }
    }
    if total == 0 || present.saturating_mul(100) < total.saturating_mul(MIN_COVERAGE_PERCENT) {
        reasons.push(Reason::Coverage {
            translated: present,
            total,
        });
    }
    stale(locale, source, translated, approvals, report);
    LocaleStatus {
        locale: crate::report::escape(locale),
        enabled: reasons.is_empty(),
        reasons,
        fallback_keys,
    }
}

/// Approvals that no longer describe the catalogs ("needs editing", 26 §12.3).
fn stale(
    locale: &str,
    source: &Catalog,
    translated: &Catalog,
    approvals: &BTreeMap<String, Approval>,
    report: &mut Report,
) {
    for (key, approval) in approvals {
        let (code, detail) =
            if !source.entries.contains_key(key) || !translated.entries.contains_key(key) {
                (
                    "orphan-approval",
                    "approval for a string that does not exist",
                )
            } else if approval.source_changed(&source_hash(source, key)) {
                ("stale-source", "the English string changed since approval")
            } else if approval.translation_changed(&translation_hash(locale, translated, key)) {
                (
                    "stale-translation",
                    "the translation changed since approval",
                )
            } else {
                continue;
            };
        report.add(Severity::Warning, locale, key, code, detail);
    }
}
