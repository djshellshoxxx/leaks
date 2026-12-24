// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-locale approval manifest (26 §12.2, I18N-004, I18N-016).
//!
//! ```toml
//! format = 1
//! locale = "fr"
//! surface = "source-ui"
//!
//! [[string]]
//! key = "sui-mode-anonymous"
//! source_sha256 = "…"        # hash of the English message that was reviewed
//! translation_sha256 = "…"   # hash of the translated message that was approved
//! translator = "t.martin"
//! reviewers = ["a.bernard", "c.petit"]
//! back_translation_by = "content.owner"   # required for tier0
//! legal_reviewer = "avocat.durand"        # required for legal
//! ```
//!
//! The manifest records approvals; it does not authenticate them. Its integrity comes from
//! the reviewed, signed merge and the signed release that carries it (26 §12.3).

use std::collections::{BTreeMap, BTreeSet};

use candor_core::hash::sha256;
use serde::Deserialize;

use crate::LocaleInput;
use crate::catalog::{Catalog, Class, Review};
use crate::render::canonical;
use crate::report::Report;

/// Size limit of one manifest file.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_REVIEWERS: usize = 16;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    locale: String,
    surface: String,
    #[serde(default, rename = "string")]
    strings: Vec<Approval>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    key: String,
    source_sha256: String,
    translation_sha256: String,
    #[serde(default)]
    translator: String,
    #[serde(default)]
    reviewers: Vec<String>,
    #[serde(default)]
    back_translation_by: String,
    #[serde(default)]
    legal_reviewer: String,
}

impl Approval {
    pub(crate) fn source_changed(&self, current: &str) -> bool {
        self.source_sha256 != current
    }

    pub(crate) fn translation_changed(&self, current: &str) -> bool {
        self.translation_sha256 != current
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash of the English message `key` (with everything it references).
pub(crate) fn source_hash(source: &Catalog, key: &str) -> String {
    hex(&sha256(&[
        b"candor-i18n/v1/source\0",
        &canonical(source, key),
    ]))
}

/// Hash of the translated message `key`, bound to its locale.
pub(crate) fn translation_hash(locale: &str, catalog: &Catalog, key: &str) -> String {
    hex(&sha256(&[
        b"candor-i18n/v1/translation\0",
        &(locale.len() as u64).to_be_bytes(),
        locale.as_bytes(),
        &canonical(catalog, key),
    ]))
}

/// Parses the manifest of `locale`. Any defect is an error finding and yields no approvals.
pub(crate) fn parse(
    surface: &str,
    locale: &str,
    text: &str,
    report: &mut Report,
) -> BTreeMap<String, Approval> {
    let mut out = BTreeMap::new();
    let mut fail = |key: &str, detail: &str| report.error(locale, key, "bad-manifest", detail);
    if text.len() > MAX_MANIFEST_BYTES {
        fail("-", "manifest larger than 1 MiB");
        return out;
    }
    let manifest: Manifest = match toml::from_str(text) {
        Ok(m) => m,
        Err(e) => {
            fail("-", e.message());
            return out;
        }
    };
    if manifest.format != 1 || manifest.locale != locale || manifest.surface != surface {
        fail("-", "format, locale or surface does not match this run");
        return out;
    }
    let mut duplicates = BTreeSet::new();
    for approval in manifest.strings {
        let key = approval.key.clone();
        if out.insert(key.clone(), approval).is_some() {
            fail(&key, "listed more than once");
            duplicates.insert(key);
        }
    }
    for key in duplicates {
        out.remove(&key);
    }
    out
}

/// A reviewer or translator identity: a short ASCII handle, compared without case, so that
/// look-alike spellings cannot count one person twice.
fn identity(s: &str) -> Option<String> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    ok.then(|| s.to_ascii_lowercase())
}

/// Checks that `approval` is current and complete for a string that needs `review`.
pub(crate) fn verify(
    approval: Option<&Approval>,
    Review { class, legal }: Review,
    source: &str,
    translation: &str,
) -> Result<(), &'static str> {
    let a = approval.ok_or("no approval")?;
    if a.source_changed(source) {
        return Err("the English string changed since approval");
    }
    if a.translation_changed(translation) {
        return Err("the translation changed since approval");
    }
    let translator = identity(&a.translator).ok_or("no valid translator")?;
    if a.reviewers.len() > MAX_REVIEWERS {
        return Err("too many reviewers");
    }
    let mut reviewers = BTreeSet::new();
    for r in &a.reviewers {
        let r = identity(r).ok_or("invalid reviewer identity")?;
        if r == translator {
            return Err("the translator cannot be a reviewer");
        }
        reviewers.insert(r);
    }
    let needed = if class == Class::Tier0 { 2 } else { 1 };
    if class != Class::Legal && reviewers.len() < needed {
        return Err("not enough independent reviewers");
    }
    let independent = |s: &str| identity(s).is_some_and(|i| i != translator);
    if class == Class::Tier0 && !independent(&a.back_translation_by) {
        return Err("no independent back-translation check");
    }
    if legal && !independent(&a.legal_reviewer) {
        return Err("no legal reviewer");
    }
    Ok(())
}

/// See [`crate::skeleton`]; must run on the worker thread.
pub(crate) fn skeleton(surface: &str, source: &LocaleInput, locale: &LocaleInput) -> String {
    let mut ignored = Report::default();
    let english = Catalog::parse(&source.tag, &source.files, &mut ignored);
    let translated = Catalog::parse(&locale.tag, &locale.files, &mut ignored);
    let mut out = format!(
        "# SPDX-License-Identifier: CC-BY-SA-4.0\nformat = 1\nlocale = {}\nsurface = {}\n",
        quoted(&locale.tag),
        quoted(surface)
    );
    for key in english.entries.keys() {
        let review = english.review(key);
        if review.class == Class::Ui || !translated.entries.contains_key(key) {
            continue;
        }
        out.push_str(&format!(
            "\n[[string]]\n# class: {}\nkey = {}\nsource_sha256 = \"{}\"\ntranslation_sha256 = \"{}\"\ntranslator = \"\"\nreviewers = []\n",
            review.describe(),
            quoted(key),
            source_hash(&english, key),
            translation_hash(&locale.tag, &translated, key),
        ));
        if review.class == Class::Tier0 {
            out.push_str("back_translation_by = \"\"\n");
        }
        if review.legal {
            out.push_str("legal_reviewer = \"\"\n");
        }
    }
    out
}

/// A TOML basic string.
fn quoted(s: &str) -> String {
    let mut out = String::from('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
