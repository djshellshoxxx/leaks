// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compares each translated message with its English source (IMP-RM6-001, I18N-006).

use std::collections::{BTreeMap, BTreeSet};

use fluent_syntax::ast;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use crate::LocaleInput;
use crate::catalog::{Catalog, Class, Entry};
use crate::chars::{
    Script, expected_script, invisible_allowed, is_bidi_control, is_bidi_mark,
    is_compatibility_lookalike, is_invisible, is_rtl, script, skeleton,
};
use crate::detect::{Artifacts, Kind, artifacts};
use crate::render::{Expansion, PLACEHOLDER, Ref, RenderError, Rendered, expand};
use crate::report::{Report, Severity};
use crate::{gate, manifest};

/// A translation may be at most 5/2 the length of the source (26 §12.3).
const MAX_RATIO_NUMERATOR: usize = 5;
const MAX_RATIO_DENOMINATOR: usize = 2;

pub(crate) fn run(surface: &str, source: &LocaleInput, locales: &[LocaleInput]) -> Report {
    let mut report = Report::default();
    let english = Catalog::parse(&source.tag, &source.files, &mut report);
    check_source(&source.tag, &english, &mut report);
    let source_broken = report.has_at_least(Severity::Error);
    for locale in locales {
        let tag = locale.tag.as_str();
        let mut local = Report::default();
        let translated = Catalog::parse(tag, &locale.files, &mut local);
        check_locale(tag, &english, &translated, &mut local);
        let approvals = locale
            .approvals
            .as_deref()
            .map(|text| manifest::parse(surface, tag, text, &mut local))
            .unwrap_or_default();
        let status = gate::evaluate(
            tag,
            &english,
            &translated,
            &approvals,
            source_broken,
            &mut local,
        );
        report.findings.append(&mut local.findings);
        report.dropped = report.dropped.saturating_add(local.dropped);
        report.locales.push(status);
    }
    report
}

/// The parts of a message: its value (`""`) and its attributes.
fn parts(entry: &Entry) -> BTreeMap<&str, &ast::Pattern<String>> {
    let mut out: BTreeMap<&str, &ast::Pattern<String>> = entry
        .attributes
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    if let Some(v) = &entry.value {
        out.insert("", v);
    }
    out
}

fn render(
    locale: &str,
    key: &str,
    catalog: &Catalog,
    pattern: &ast::Pattern<String>,
    report: &mut Report,
) -> Option<Expansion> {
    match expand(catalog, pattern) {
        Ok(r) => Some(r),
        Err(RenderError::TooComplex) => {
            report.error(
                locale,
                key,
                "too-complex",
                "too many variants or references",
            );
            None
        }
        Err(RenderError::Unresolved(id)) => {
            report.error(locale, key, "unresolved-reference", &id);
            None
        }
    }
}

/// The source is reviewed code, but the character rules apply to it too.
fn check_source(locale: &str, english: &Catalog, report: &mut Report) {
    if english.entries.is_empty() {
        report.error(
            locale,
            "-",
            "empty-source",
            "the source catalog has no messages",
        );
    }
    for (key, entry) in &english.entries {
        for pattern in parts(entry).values() {
            let Some(expansion) = render(locale, key, english, pattern, report) else {
                continue;
            };
            let renders = expansion.renders.iter().map(|r| &r.text);
            for text in renders.chain(&expansion.arguments) {
                characters(locale, key, text, report);
            }
        }
    }
}

fn check_locale(locale: &str, english: &Catalog, translated: &Catalog, report: &mut Report) {
    for (key, entry) in &english.entries {
        match translated.entries.get(key) {
            Some(t) => compare(locale, key, (english, entry), (translated, t), report),
            None if key.starts_with('-') => {}
            None => {
                let class = english.review(key).class;
                let severity = if class == Class::Ui {
                    Severity::Info
                } else {
                    Severity::Warning
                };
                report.add(severity, locale, key, "missing-key", class.as_str());
            }
        }
    }
    for key in translated.entries.keys() {
        if !english.entries.contains_key(key) {
            report.error(
                locale,
                key,
                "extra-key",
                "not in the English catalog (obsolete?)",
            );
        }
    }
}

/// What the English message allows the translation to contain.
#[derive(Default)]
struct Allowed {
    artifacts: Artifacts,
    refs: BTreeSet<Ref>,
    /// Capitalised ASCII words (product names) that must not be imitated.
    names: BTreeSet<String>,
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphabetic() || is_combining_mark(c)))
        .filter(|w| !w.is_empty())
}

fn blank(text: &str) -> bool {
    text.chars().all(char::is_whitespace)
}

/// Visible length: NFC characters, runs of white space counted once, placeables not counted.
fn length(text: &str) -> usize {
    let mut space = false;
    let mut n = 0usize;
    for c in text.trim().nfc() {
        if c == PLACEHOLDER {
            space = false;
            continue;
        }
        let is_space = c.is_whitespace();
        if !(is_space && space) {
            n = n.saturating_add(1);
        }
        space = is_space;
    }
    n
}

fn compare(
    locale: &str,
    key: &str,
    (english, source): (&Catalog, &Entry),
    (translated, translation): (&Catalog, &Entry),
    report: &mut Report,
) {
    // In security and legal text an added number (a hotline, a short code) is an error.
    let strict_numbers = english.review(key).class != Class::Ui;
    let source_parts = parts(source);
    let translated_parts = parts(translation);
    let shape = |name: &str, what: &str| {
        if name.is_empty() {
            format!("value {what}")
        } else {
            format!("attribute .{name} {what}")
        }
    };
    for name in source_parts.keys() {
        if !translated_parts.contains_key(name) {
            report.error(locale, key, "shape-changed", &shape(name, "removed"));
        }
    }

    let mut allowed = Allowed::default();
    let mut source_renders: BTreeMap<&str, Vec<Rendered>> = BTreeMap::new();
    for (name, pattern) in &source_parts {
        // Errors in the source are reported by `check_source`.
        let Ok(Expansion { renders, arguments }) = expand(english, pattern) else {
            report.error(
                locale,
                key,
                "bad-source",
                "the English string cannot be expanded",
            );
            return;
        };
        for a in &arguments {
            allowed.artifacts.extend(artifacts(a));
        }
        for r in &renders {
            allowed.artifacts.extend(artifacts(&r.text));
            allowed.refs.extend(r.printed.iter().cloned());
            allowed.refs.extend(r.selected.iter().cloned());
            allowed.names.extend(
                words(&r.text)
                    .filter(|w| {
                        w.len() >= 3 && w.is_ascii() && w.starts_with(|c: char| c.is_uppercase())
                    })
                    .map(str::to_ascii_lowercase),
            );
        }
        source_renders.insert(name, renders);
    }

    let mut used = BTreeSet::new();
    for (name, pattern) in &translated_parts {
        let original = source_renders.get(name);
        if original.is_none() {
            report.error(locale, key, "shape-changed", &shape(name, "added"));
        }
        let Some(Expansion { renders, arguments }) =
            render(locale, key, translated, pattern, report)
        else {
            continue;
        };
        for a in &arguments {
            characters(locale, key, a, report);
            additions(locale, key, a, &allowed, strict_numbers, report);
        }
        let required: BTreeSet<Ref> = original
            .and_then(|o| o.iter().find(|r| r.default))
            .map(|r| r.printed.clone())
            .unwrap_or_default();
        let limit = original.map(|o| o.iter().map(|r| length(&r.text)).max().unwrap_or(0));
        // Blanking a warning is as bad as rewriting it.
        let needs_text = original.is_some_and(|o| o.iter().all(|r| !blank(&r.text)));
        for r in &renders {
            characters(locale, key, &r.text, report);
            additions(locale, key, &r.text, &allowed, strict_numbers, report);
            used.extend(r.printed.iter().cloned());
            used.extend(r.selected.iter().cloned());
            for missing in required.difference(&r.printed) {
                if !r.exempt.contains(missing) {
                    report.error(
                        locale,
                        key,
                        "placeable-removed",
                        &format!("{} missing from a variant", missing.describe()),
                    );
                }
            }
            if needs_text && blank(&r.text) {
                report.error(locale, key, "empty-translation", "a variant shows nothing");
            }
            let len = length(&r.text);
            if let Some(max) = limit
                && len.saturating_mul(MAX_RATIO_DENOMINATOR)
                    > max.saturating_mul(MAX_RATIO_NUMERATOR)
            {
                let detail = format!("{len} characters, English has {max} (limit 2.5x)");
                report.error(locale, key, "too-long", &detail);
            }
        }
    }
    for added in used.difference(&allowed.refs) {
        report.error(locale, key, "placeable-added", &added.describe());
    }
    for removed in allowed.refs.difference(&used) {
        report.error(locale, key, "placeable-removed", &removed.describe());
    }
}

/// Contact points and markup that the English message does not have.
fn additions(
    locale: &str,
    key: &str,
    text: &str,
    allowed: &Allowed,
    strict_numbers: bool,
    report: &mut Report,
) {
    for (kind, found) in artifacts(text).difference(&allowed.artifacts) {
        let severity = if *kind == Kind::Number && !strict_numbers {
            Severity::Warning
        } else {
            Severity::Error
        };
        report.add(severity, locale, key, kind.code(), found);
    }
    for word in words(text).filter(|w| !w.is_ascii()) {
        let folded: String = word.nfkc().map(skeleton).collect();
        if folded.is_ascii() && allowed.names.contains(&folded.to_ascii_lowercase()) {
            report.error(locale, key, "confusable-term", &code_points(word));
        }
    }
}

fn code_points(s: &str) -> String {
    s.chars()
        .take(16)
        .map(|c| format!("U+{:04X}", u32::from(c)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Bidirectional controls, invisible characters and script mixing.
fn characters(locale: &str, key: &str, text: &str, report: &mut Report) {
    let chars: Vec<char> = text.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == PLACEHOLDER {
            continue;
        }
        let previous = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
        let next = chars.get(i.saturating_add(1)).copied();
        let code = if is_bidi_control(c) {
            "bidi-control"
        } else if is_bidi_mark(c) {
            if is_rtl(locale) {
                report.add(
                    Severity::Info,
                    locale,
                    key,
                    "bidi-mark",
                    &code_points(&c.to_string()),
                );
                continue;
            }
            "bidi-mark"
        } else if is_invisible(c) {
            if invisible_allowed(previous, c, next) {
                continue;
            }
            "invisible-char"
        } else if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
            "control-char"
        } else if is_compatibility_lookalike(c) {
            "lookalike-char"
        } else {
            continue;
        };
        report.error(locale, key, code, &code_points(&c.to_string()));
    }
    let expected = expected_script(locale);
    for word in words(text) {
        let scripts: BTreeSet<Script> = word.chars().map(script).collect();
        let foreign = scripts
            .iter()
            .any(|s| !matches!(s, Script::Latin | Script::Other));
        if !foreign {
            continue;
        }
        if scripts.contains(&Script::Latin) {
            report.error(locale, key, "mixed-script", &code_points(word));
        } else if scripts
            .iter()
            .any(|s| *s != Script::Other && Some(*s) != expected)
        {
            report.error(locale, key, "foreign-script", &code_points(word));
        }
    }
}
