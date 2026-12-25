// SPDX-License-Identifier: AGPL-3.0-or-later
//! Findings, per-locale gate status and their text form.
//!
//! Catalog content is untrusted: everything echoed back is escaped to printable ASCII, so a
//! translation cannot inject terminal sequences or CI workflow commands into the report.

use std::fmt;

/// Upper bound on stored findings (hostile input cannot exhaust memory).
const MAX_FINDINGS: usize = 2000;
/// Upper bound on the echoed characters of one detail.
const MAX_DETAIL_CHARS: usize = 120;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational; never fails a run.
    Info,
    /// Fails a `--strict` run.
    Warning,
    /// Always fails the run and disables the locale.
    Error,
}

/// One problem in one catalog entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// Locale tag (the source locale for source-catalog problems).
    pub locale: String,
    /// Fluent message id (`-id` for terms), or a file name for file-level problems.
    pub key: String,
    /// Stable rule name, e.g. `added-url`.
    pub code: &'static str,
    /// Escaped detail.
    pub detail: String,
}

/// Why a locale is disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The locale or the source catalog has error findings.
    LintErrors,
    /// A Tier-0 string is not translated.
    Tier0Missing(String),
    /// A Tier-0 string has no current, complete approval.
    Tier0NotApproved(String, &'static str),
    /// Fewer than 95 % of the source strings are translated (I18N-005).
    Coverage {
        /// Translated messages.
        translated: usize,
        /// Source messages.
        total: usize,
    },
}

/// Release gate result of one translated locale (I18N-005, IMP-RM6-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleStatus {
    /// Locale tag.
    pub locale: String,
    /// `true` only if `reasons` is empty.
    pub enabled: bool,
    /// Why the locale is disabled.
    pub reasons: Vec<Reason>,
    /// `sec:critical` / `legal` keys without a current approval: the runtime must show the
    /// English string for these (26 §12.2).
    pub fallback_keys: Vec<String>,
}

/// Result of one lint run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Findings in the order found.
    pub findings: Vec<Finding>,
    /// One status per translated locale.
    pub locales: Vec<LocaleStatus>,
    /// Findings dropped because the list was full. They still count as errors.
    pub dropped: usize,
}

impl Report {
    pub(crate) fn add(
        &mut self,
        severity: Severity,
        locale: &str,
        key: &str,
        code: &'static str,
        detail: &str,
    ) {
        let finding = Finding {
            severity,
            locale: escape(locale),
            key: escape(key),
            code,
            detail: escape(detail),
        };
        if self.findings.contains(&finding) {
            return;
        }
        if self.findings.len() >= MAX_FINDINGS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.findings.push(finding);
    }

    pub(crate) fn error(&mut self, locale: &str, key: &str, code: &'static str, detail: &str) {
        self.add(Severity::Error, locale, key, code, detail);
    }

    /// The run could not complete: one error and every locale disabled.
    pub(crate) fn aborted<'a>(tags: impl Iterator<Item = &'a str>) -> Report {
        let mut report = Report::default();
        report.error("-", "-", "aborted", "the lint did not complete");
        report.locales = tags
            .map(|t| LocaleStatus {
                locale: escape(t),
                enabled: false,
                reasons: vec![Reason::LintErrors],
                fallback_keys: Vec::new(),
            })
            .collect();
        report
    }

    /// `true` if any finding is at least `severity`.
    pub fn has_at_least(&self, severity: Severity) -> bool {
        self.dropped > 0 || self.findings.iter().any(|f| f.severity >= severity)
    }

    /// `true` if the run must fail. `strict` also fails on warnings; `require_enabled`
    /// (release gate) also fails on any disabled locale.
    pub fn failed(&self, strict: bool, require_enabled: bool) -> bool {
        let floor = if strict {
            Severity::Warning
        } else {
            Severity::Error
        };
        self.has_at_least(floor) || (require_enabled && self.locales.iter().any(|l| !l.enabled))
    }
}

/// Escapes untrusted text to printable ASCII and truncates it.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i >= MAX_DETAIL_CHARS {
            out.push_str("...");
            break;
        }
        if c == ' ' || (c.is_ascii_graphic() && c != '\\') {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
    }
    out
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::LintErrors => f.write_str("lint errors"),
            Reason::Tier0Missing(k) => write!(f, "tier0 string {} not translated", escape(k)),
            Reason::Tier0NotApproved(k, why) => {
                write!(f, "tier0 string {} not approved ({why})", escape(k))
            }
            Reason::Coverage { translated, total } => {
                write!(
                    f,
                    "only {translated} of {total} strings translated (< 95 %)"
                )
            }
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for x in &self.findings {
            let level = match x.severity {
                Severity::Info => "info",
                Severity::Warning => "warning",
                Severity::Error => "error",
            };
            writeln!(
                f,
                "{level}: [{}] {}: {}: {}",
                x.locale, x.key, x.code, x.detail
            )?;
        }
        if self.dropped > 0 {
            writeln!(f, "error: {} further findings not shown", self.dropped)?;
        }
        for l in &self.locales {
            let state = if l.enabled { "enabled" } else { "DISABLED" };
            writeln!(f, "locale {}: {state}", l.locale)?;
            for r in &l.reasons {
                writeln!(f, "  reason: {r}")?;
            }
            for k in &l.fallback_keys {
                writeln!(f, "  english fallback: {}", escape(k))?;
            }
        }
        Ok(())
    }
}
