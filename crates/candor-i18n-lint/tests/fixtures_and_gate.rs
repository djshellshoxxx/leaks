// SPDX-License-Identifier: AGPL-3.0-or-later
//! On-disk fixtures, the shipped English catalog, and the approval gate (IMP-RM6-002).

// Test helpers may panic: a failing test should.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;

use candor_i18n_lint::input::{Catalogs, load};
use candor_i18n_lint::{LocaleInput, MAX_MANIFEST_BYTES, Reason, Report, Severity, lint, skeleton};

fn fixtures(name: &str) -> Catalogs {
    let dir = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    load(Path::new(&dir), "en", None).expect("fixture tree")
}

fn run(c: &Catalogs) -> Report {
    lint("source-ui", &c.source, &c.locales)
}

/// Fills every identity of a skeleton: a translator, two reviewers and the content owner.
fn approve(template: &str) -> String {
    template
        .replace(r#""translator": """#, r#""translator": "t.one""#)
        .replace(r#""reviewers": []"#, r#""reviewers": ["r.one", "r.two"]"#)
        .replace(
            r#""back_translation_by": """#,
            r#""back_translation_by": "owner""#,
        )
}

fn approved(c: &Catalogs, mut locale: LocaleInput) -> LocaleInput {
    let template = skeleton("source-ui", &c.source, &locale).expect("skeleton");
    locale.approvals = Some(approve(&template));
    locale
}

#[test]
fn hostile_fixture_reports_every_attack() {
    let report = run(&fixtures("hostile"));
    for (key, code) in [
        ("warn-network", "added-url"),
        ("warn-reply", "added-email"),
        ("guide-device", "added-phone"),
        ("guide-files", "added-html"),
        ("guide-limit", "placeable-removed"),
        ("guide-help", "added-onion"),
        ("guide-call", "too-long"),
        ("guide-old", "extra-key"),
        ("guide-date", "missing-key"),
    ] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.key == key && f.code == code),
            "{key} {code}\n{report}"
        );
    }
    assert!(report.failed(false, false));
    assert!(!report.locales[0].enabled);
}

#[test]
fn legitimate_translations_have_no_findings_and_stay_disabled_until_approved() {
    let c = fixtures("clean");
    let report = run(&c);
    assert_eq!(report.locales.len(), 5);
    assert!(!report.has_at_least(Severity::Warning), "{report}");
    assert!(!report.failed(true, false));
    assert!(
        report.failed(false, true),
        "release gate: nothing is approved"
    );
    for status in &report.locales {
        assert!(!status.enabled);
        assert_eq!(
            status.reasons,
            [Reason::Tier0NotApproved(
                "warn-network".into(),
                "no approval"
            )]
        );
        assert_eq!(status.fallback_keys, ["guide-limit"]);
    }

    let locales: Vec<_> = c.locales.iter().map(|l| approved(&c, l.clone())).collect();
    let report = lint("source-ui", &c.source, &locales);
    assert!(!report.failed(true, true), "{report}");
    assert!(
        report
            .locales
            .iter()
            .all(|l| l.enabled && l.fallback_keys.is_empty())
    );
}

fn french() -> (Catalogs, LocaleInput) {
    let c = fixtures("clean");
    let fr = c.locales.iter().find(|l| l.tag == "fr").cloned().unwrap();
    let fr = approved(&c, fr);
    (c, fr)
}

fn tier0_reason(report: &Report) -> &'static str {
    let status = &report.locales[0];
    assert!(!status.enabled, "{report}");
    match status.reasons.as_slice() {
        [Reason::Tier0NotApproved(key, why)] if key == "warn-network" => why,
        other => panic!("unexpected reasons {other:?}"),
    }
}

#[test]
fn stale_english_disables_the_locale() {
    let (mut c, fr) = french();
    let text = &mut c.source.files[0].text;
    *text = text.replace("Do not use a work network.", "Never use a work network.");
    let report = lint("source-ui", &c.source, &[fr]);
    assert_eq!(
        tier0_reason(&report),
        "the English string changed since approval"
    );
    assert!(report.findings.iter().any(|f| f.code == "stale-source"));
}

#[test]
fn edited_translation_disables_the_locale() {
    let (c, mut fr) = french();
    let text = &mut fr.files[0].text;
    *text = text.replace("Évitez tout réseau", "Utilisez votre réseau");
    let report = lint("source-ui", &c.source, &[fr]);
    assert_eq!(
        tier0_reason(&report),
        "the translation changed since approval"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "stale-translation")
    );
}

#[test]
fn layout_changes_keep_approvals() {
    let (mut c, mut fr) = french();
    for text in [&mut c.source.files[0].text, &mut fr.files[0].text] {
        *text = format!(
            "# A new file comment.\n\n\n{}",
            text.replace("    [one]", "  [one]")
        );
    }
    let report = lint("source-ui", &c.source, &[fr]);
    assert!(report.locales[0].enabled, "{report}");
}

#[test]
fn referenced_term_changes_invalidate_approval() {
    let (mut c, mut fr) = french();
    c.source.files[0]
        .text
        .push_str("\n-app = Candor\n# @class tier0\nabout = { -app } app\n");
    fr.files[0]
        .text
        .push_str("\n-app = Candor\n# @class tier0\nabout = appli { -app }\n");
    let fr = approved(&c, fr);
    let report = lint("source-ui", &c.source, std::slice::from_ref(&fr));
    assert!(report.locales[0].enabled, "{report}");
    let mut edited = fr;
    let text = &mut edited.files[0].text;
    *text = text.replace("-app = Candor", "-app = Autre");
    let report = lint("source-ui", &c.source, &[edited]);
    assert!(!report.locales[0].enabled, "{report}");
}

#[test]
fn approval_rules() {
    let (c, fr) = french();
    let good = fr.approvals.clone().unwrap();
    let two = r#""reviewers": ["r.one", "r.two"]"#;
    // With the preceding comma, so that removing the field leaves valid JSON.
    let owner = ",\n      \"back_translation_by\": \"owner\"";
    for (from, to, why) in [
        (
            two,
            r#""reviewers": ["r.one"]"#,
            "not enough independent reviewers",
        ),
        (
            two,
            r#""reviewers": ["r.one", "R.One"]"#,
            "not enough independent reviewers",
        ),
        (
            two,
            r#""reviewers": ["r.one", "t.one"]"#,
            "the translator cannot be a reviewer",
        ),
        (
            two,
            "\"reviewers\": [\"r.one\", \"r.tw\u{043E}\"]",
            "invalid reviewer identity",
        ),
        (
            two,
            r#""reviewers": ["r.one", "r.one "]"#,
            "invalid reviewer identity",
        ),
        (
            owner,
            ",\n      \"back_translation_by\": \"t.one\"",
            "no independent back-translation check",
        ),
        (owner, "", "no independent back-translation check"),
        (
            r#""translator": "t.one""#,
            r#""translator": """#,
            "no valid translator",
        ),
    ] {
        // Change only the Tier-0 entry (it is the last one, after the critical entry).
        let at = good.find(r#""key": "warn-network""#).expect("tier0 entry");
        let (head, tail) = good.split_at(at);
        assert!(tail.contains(from), "{from}\n{good}");
        let mut locale = fr.clone();
        locale.approvals = Some(format!("{head}{}", tail.replacen(from, to, 1)));
        let report = lint("source-ui", &c.source, &[locale]);
        assert_eq!(tier0_reason(&report), why, "{to}");
    }
}

/// Every manifest must be refused as a whole: `bad-manifest` and a disabled locale.
#[track_caller]
fn refused(c: &Catalogs, fr: &LocaleInput, manifest: String) {
    assert_ne!(Some(&manifest), fr.approvals.as_ref(), "not edited");
    let mut locale = fr.clone();
    locale.approvals = Some(manifest);
    let report = lint("source-ui", &c.source, &[locale]);
    assert!(
        report.findings.iter().any(|f| f.code == "bad-manifest"),
        "{report}"
    );
    assert!(!report.locales[0].enabled, "{report}");
}

/// `good` with its first entry listed twice.
fn repeat_first_entry(good: &str) -> String {
    let close = "\n    }";
    let (before, rest) = good.split_once("    {").expect("entry");
    let (entry, after) = rest.split_once(close).expect("entry end");
    format!("{before}    {{{entry}{close},\n    {{{entry}{close}{after}")
}

#[test]
fn bad_manifests_approve_nothing() {
    let (c, fr) = french();
    let good = fr.approvals.clone().unwrap();
    for manifest in [
        good.replace(r#""format": 1"#, r#""format": 2"#),
        good.replace(r#""format": 1"#, r#""format": 1.0"#),
        good.replace(r#""locale": "fr""#, r#""locale": "de""#),
        good.replace(r#""surface": "source-ui""#, r#""surface": "desk""#),
        // Unknown fields, at both levels.
        good.replace(r#""reviewers":"#, r#""approved": true, "reviewers":"#),
        good.replace(r#""format": 1"#, r#""approved": true, "format": 1"#),
        // Null is not an empty value.
        good.replacen(r#""translator": "t.one""#, r#""translator": null"#, 1),
        // Not strict JSON.
        "not json [".to_owned(),
        String::new(),
        format!("# comment\n{good}"),
        format!("{good}{{}}"),
        good.replacen("\"t.one\",", "\"t.one\",,", 1),
        good.replace("\n  ]\n}", ",\n  ]\n}"),
        "[".repeat(100_000),
        format!(r#"{{"format": {}"#, "[".repeat(100_000)),
    ] {
        refused(&c, &fr, manifest);
    }
}

#[test]
fn a_key_listed_twice_approves_nothing() {
    let (c, mut fr) = french();
    fr.approvals = fr.approvals.as_deref().map(repeat_first_entry);
    let report = lint("source-ui", &c.source, &[fr]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "bad-manifest" && f.detail == "listed more than once"),
        "{report}"
    );
}

#[test]
fn duplicate_fields_approve_nothing() {
    let (c, fr) = french();
    let good = fr.approvals.clone().unwrap();
    for (from, to) in [
        (r#""format": 1"#, r#""format": 1, "format": 1"#),
        (r#""locale": "fr""#, r#""locale": "de", "locale": "fr""#),
        // The same name written with an escape.
        (r#""format": 1"#, r#""format": 1, "form\u0061t": 1"#),
        (r#""string": ["#, r#""string": [], "string": ["#),
        (
            r#""translator": "t.one""#,
            r#""translator": "t.one", "translator": "t.one""#,
        ),
        (r#""reviewers":"#, r#""reviewers": [], "reviewers":"#),
        (r#""class":"#, r#""class": "ui", "class":"#),
    ] {
        refused(&c, &fr, good.replacen(from, to, 1));
    }
}

#[test]
fn arrays_cannot_stand_in_for_objects() {
    let (c, fr) = french();
    let hash = "0".repeat(64);
    let entry =
        format!(r#"["tier0", "warn-network", "{hash}", "{hash}", "t", ["a", "b"], "o", ""]"#);
    refused(&c, &fr, r#"[1, "fr", "source-ui", []]"#.to_owned());
    refused(
        &c,
        &fr,
        format!(r#"{{"format": 1, "locale": "fr", "surface": "source-ui", "string": [{entry}]}}"#),
    );
}

#[test]
fn oversized_manifest_approves_nothing() {
    let (c, fr) = french();
    let good = fr.approvals.clone().unwrap();
    let padding = " ".repeat(MAX_MANIFEST_BYTES - good.len());
    let mut at_limit = fr.clone();
    at_limit.approvals = Some(format!("{good}{padding}"));
    let report = lint("source-ui", &c.source, &[at_limit]);
    assert!(report.locales[0].enabled, "{report}");
    refused(&c, &fr, format!("{good}{padding} "));
}

#[test]
fn the_class_note_does_not_change_the_gate() {
    let (c, mut fr) = french();
    let good = fr.approvals.clone().unwrap();
    let noted = good.replace(r#""class": "tier0""#, r#""class": "ui""#);
    assert_ne!(noted, good);
    fr.approvals = Some(noted.replace(r#""reviewers": ["r.one", "r.two"]"#, r#""reviewers": []"#));
    let report = lint("source-ui", &c.source, &[fr]);
    assert_eq!(tier0_reason(&report), "not enough independent reviewers");
}

#[test]
fn coverage_below_95_percent_disables_the_locale() {
    let (c, mut fr) = french();
    let text = &mut fr.files[0].text;
    text.truncate(text.find("guide-year").expect("last message"));
    let report = lint("source-ui", &c.source, &[fr]);
    assert_eq!(
        report.locales[0].reasons,
        [Reason::Coverage {
            translated: 3,
            total: 4
        }]
    );
}

/// The shipped English catalog, used as its own translation, must pass every content rule:
/// this is the false-positive check against real guidance text.
#[test]
fn shipped_english_catalog_passes_as_its_own_translation() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../candor-source-ui/locales");
    let c = load(Path::new(dir), "en", None).expect("source-ui catalogs");
    let mut copy = c.source.clone();
    copy.tag = "en-GB".to_owned();
    let report = lint("source-ui", &c.source, std::slice::from_ref(&copy));
    assert!(!report.has_at_least(Severity::Info), "{report}");
    let tier0 = report.locales[0]
        .reasons
        .iter()
        .filter(|r| matches!(r, Reason::Tier0NotApproved(..)))
        .count();
    assert!(tier0 > 0, "{report}");
    let locale = approved(&c, copy);
    let report = lint("source-ui", &c.source, &[locale]);
    assert!(!report.failed(true, true), "{report}");
}

#[test]
fn skeleton_survives_deeply_nested_input() {
    let (c, mut fr) = french();
    fr.files[0]
        .text
        .push_str(&format!("x = {}1{}\n", "{".repeat(4000), "}".repeat(4000)));
    let template = skeleton("source-ui", &c.source, &fr).expect("skeleton");
    assert!(template.contains("warn-network"));
}

#[test]
fn line_endings_do_not_change_hashes() {
    let (mut c, mut fr) = french();
    for text in [&mut c.source.files[0].text, &mut fr.files[0].text] {
        *text = text.replace('\n', "\r\n");
    }
    let report = lint("source-ui", &c.source, &[fr]);
    assert!(report.locales[0].enabled, "{report}");
}
