// SPDX-License-Identifier: AGPL-3.0-or-later
//! `candor-i18n-lint` — translation security lint and approval gate for Fluent catalogs
//! (26 §12.3, I18N-005, I18N-006, IMP-RM6-001, IMP-RM6-002).
//!
//! Translations are untrusted input: a compromised translator account may try to insert a
//! phishing address into safety guidance. The library takes catalog *texts* (no filesystem
//! access), compares every translated message with its English source and returns a
//! [`Report`]. [`input`] is the only module that reads files.
//!
//! The lint is a filter, not a proof: it cannot judge meaning (an address spelled out in
//! words, or a mistranslated warning, passes). Human review (26 §12.2) remains required.

mod catalog;
mod chars;
pub mod cli;
mod detect;
mod gate;
pub mod input;
mod manifest;
mod render;
mod report;
mod rules;

pub use catalog::Class;
pub use manifest::MAX_MANIFEST_BYTES;
pub use report::{Finding, LocaleStatus, Reason, Report, Severity};

/// One `.ftl` file.
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// File name, used in diagnostics only.
    pub name: String,
    /// File content.
    pub text: String,
}

/// The catalog of one locale.
#[derive(Debug, Clone)]
pub struct LocaleInput {
    /// BCP 47 tag, e.g. `fr` or `zh-Hans`.
    pub tag: String,
    /// All catalog files of the locale.
    pub files: Vec<SourceFile>,
    /// Approval manifest (JSON), if the locale has one.
    pub approvals: Option<String>,
}

/// Limit per file on `{` and call `(`; bounds the recursion of the Fluent parser.
pub(crate) const MAX_OPENERS_PER_FILE: usize = 4096;
/// Stack of the worker thread: enough for `MAX_OPENERS_PER_FILE` nested levels.
const WORKER_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Runs `work` on a thread with a large stack, because the Fluent parser is recursive.
/// `None` if it panicked or could not be started.
fn on_worker<T: Send>(work: impl FnOnce() -> T + Send) -> Option<T> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(WORKER_STACK_BYTES)
            .spawn_scoped(scope, work)
            .ok()
            .and_then(|handle| handle.join().ok())
    })
}

/// Lints `locales` against the English `source` catalog of one `surface`.
///
/// A failure to complete yields a report with an error finding and no enabled locale (fail
/// closed).
pub fn lint(surface: &str, source: &LocaleInput, locales: &[LocaleInput]) -> Report {
    on_worker(|| rules::run(surface, source, locales))
        .unwrap_or_else(|| Report::aborted(locales.iter().map(|l| l.tag.as_str())))
}

/// An approval manifest template with current hashes for every translated non-`ui` string
/// of `locale`. Identities are left empty, so the template approves nothing. `None` if the
/// catalogs could not be processed.
pub fn skeleton(surface: &str, source: &LocaleInput, locale: &LocaleInput) -> Option<String> {
    on_worker(|| manifest::skeleton(surface, source, locale)).flatten()
}
