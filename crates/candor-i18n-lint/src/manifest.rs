// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-locale approval manifest (26 §12.2, I18N-004, I18N-016).
//!
//! Strict JSON: no comments, no unknown or duplicate fields, objects only where objects are
//! expected.
//!
//! ```json
//! {
//!   "format": 1,
//!   "locale": "fr",
//!   "surface": "source-ui",
//!   "string": [
//!     {
//!       "class": "tier0",
//!       "key": "sui-mode-anonymous",
//!       "source_sha256": "…",
//!       "translation_sha256": "…",
//!       "translator": "t.martin",
//!       "reviewers": ["a.bernard", "c.petit"],
//!       "back_translation_by": "content.owner"
//!     }
//!   ]
//! }
//! ```
//!
//! `source_sha256` is the hash of the English message that was reviewed and
//! `translation_sha256` that of the translated message that was approved.
//! `back_translation_by` is required for tier0 and `legal_reviewer` for legal strings.
//! `class` is a note for reviewers; the gate takes the class from the English catalog.
//!
//! The manifest records approvals; it does not authenticate them. Its integrity comes from
//! the reviewed, signed merge and the signed release that carries it (26 §12.3).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use candor_core::hash::sha256;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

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
    strings: Vec<Object<Approval>>,
}

/// A `T` written as a JSON object. A derived struct would also accept an array of its
/// fields in order; the manifest must name every value.
#[derive(Debug)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectOnly<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectOnly<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectOnly(PhantomData))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    #[serde(default, rename = "class")]
    _class: String,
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
    // serde_json rejects trailing data, and the derived visitors reject duplicate fields.
    let manifest = match serde_json::from_str::<Object<Manifest>>(text) {
        Ok(Object(m)) => m,
        Err(e) => {
            fail("-", &e.to_string());
            return out;
        }
    };
    if manifest.format != 1 || manifest.locale != locale || manifest.surface != surface {
        fail("-", "format, locale or surface does not match this run");
        return out;
    }
    let mut duplicates = BTreeSet::new();
    for Object(approval) in manifest.strings {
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

/// The manifest written by [`skeleton`], fields in file order.
#[derive(Serialize)]
struct Template<'a> {
    format: u32,
    locale: &'a str,
    surface: &'a str,
    string: Vec<TemplateEntry<'a>>,
}

#[derive(Serialize)]
struct TemplateEntry<'a> {
    class: String,
    key: &'a str,
    source_sha256: String,
    translation_sha256: String,
    translator: &'static str,
    reviewers: [&'static str; 0],
    #[serde(skip_serializing_if = "Option::is_none")]
    back_translation_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legal_reviewer: Option<&'static str>,
}

/// See [`crate::skeleton`]; must run on the worker thread.
pub(crate) fn skeleton(
    surface: &str,
    source: &LocaleInput,
    locale: &LocaleInput,
) -> Option<String> {
    let mut ignored = Report::default();
    let english = Catalog::parse(&source.tag, &source.files, &mut ignored);
    let translated = Catalog::parse(&locale.tag, &locale.files, &mut ignored);
    let mut string = Vec::new();
    for key in english.entries.keys() {
        let review = english.review(key);
        if review.class == Class::Ui || !translated.entries.contains_key(key) {
            continue;
        }
        string.push(TemplateEntry {
            class: review.describe(),
            key,
            source_sha256: source_hash(&english, key),
            translation_sha256: translation_hash(&locale.tag, &translated, key),
            translator: "",
            reviewers: [],
            back_translation_by: (review.class == Class::Tier0).then_some(""),
            legal_reviewer: review.legal.then_some(""),
        });
    }
    let template = Template {
        format: 1,
        locale: &locale.tag,
        surface,
        string,
    };
    let mut out = serde_json::to_string_pretty(&template).ok()?;
    out.push('\n');
    Some(out)
}
