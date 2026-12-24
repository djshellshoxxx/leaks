// SPDX-License-Identifier: AGPL-3.0-or-later
//! Regression tests for review findings: glued domain suffixes, call arguments, added numbers,
//! combined classes, term classes, file names and parser recursion.

// Test helpers may panic: a failing test should.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use candor_i18n_lint::{LocaleInput, Reason, Report, Severity, SourceFile, lint, skeleton};

fn catalog(tag: &str, text: &str) -> LocaleInput {
    LocaleInput {
        tag: tag.to_owned(),
        files: vec![SourceFile {
            name: "t.ftl".to_owned(),
            text: text.to_owned(),
        }],
        approvals: None,
    }
}

fn run(tag: &str, english: &str, translated: &str) -> Report {
    lint(
        "source-ui",
        &catalog("en", english),
        &[catalog(tag, translated)],
    )
}

fn has(report: &Report, severity: Severity, code: &str) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.code == code && f.severity >= severity)
}

#[track_caller]
fn rejected(tag: &str, english: &str, translation: &str, code: &str) {
    let report = run(tag, english, translation);
    assert!(
        has(&report, Severity::Error, code),
        "{translation:?}: expected {code}, got\n{report}"
    );
    assert!(report.locales.iter().all(|l| !l.enabled), "{report}");
}

const EN: &str = "a = Please read the safety guide before you send anything.\n";

/// The template of `locale`, with every identity filled in.
fn approved(english: &str, tag: &str, translated: &str) -> LocaleInput {
    let mut locale = catalog(tag, translated);
    let template = skeleton("source-ui", &catalog("en", english), &locale).expect("skeleton");
    locale.approvals = Some(
        template
            .replace(r#""translator": """#, r#""translator": "t.one""#)
            .replace(r#""reviewers": []"#, r#""reviewers": ["r.one", "r.two"]"#)
            .replace(
                r#""back_translation_by": """#,
                r#""back_translation_by": "o""#,
            )
            .replace(r#""legal_reviewer": """#, r#""legal_reviewer": "l.one""#),
    );
    locale
}

#[test]
fn a_character_glued_after_a_domain_does_not_hide_it() {
    let v3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";
    for (tag, t) in [
        ("ar", "اقرأ evil.com\u{648} الآن"),
        ("he", "קרא evil.com\u{5D5} עכשיו"),
        ("hi", "पढ़ें evil.com\u{915}\u{94B} अभी"),
        ("ka", "evil.com\u{10D0} now"),
        ("fr", "Lisez evil.com\u{301} avant."),
        ("fr", "Lisez evil.com_ avant."),
        ("fr", "Lisez _evil.com_ avant."),
        ("fr", "Lisez evil.coḿ puis evil.comé avant."),
        ("fr", "Lisez evil.com1 avant."),
        ("fr", "Lisez evil.com.\u{648} avant."),
        ("fr", "Lisez evil.com..\u{648} avant."),
        ("fr", "Lisez evil.xn--p1ai_ avant."),
        ("fr", "Lisez пример.рф_ avant."),
        ("fr", "Lisez 192.168.10.12_ avant."),
        ("fr", "Lisez 192.168.10.12.\u{648} avant."),
    ] {
        rejected(tag, EN, &format!("a = {t}\n"), "added-url");
    }
    rejected("fr", EN, "a = Lisez evil.com{ $n } avant.\n", "added-url");
    rejected(
        "ar",
        EN,
        &format!("a = \u{648}{v3}.onion\u{648}\n"),
        "added-onion",
    );
    rejected(
        "ar",
        EN,
        &format!("a = \u{648}{v3}\u{648}\n"),
        "added-onion",
    );
    // A path after the glued character is part of what was added.
    let en = "a = Read example.org today.\n";
    rejected("fr", en, "a = Lisez example.org_/evil.\n", "added-url");
}

#[test]
fn a_source_domain_may_touch_another_script() {
    let en = "a = Read example.org today.\n";
    for t in [
        "a = example.org\u{648} اقرأ\n",
        "a = example.org{ \"\" } اقرأ\n",
    ] {
        let report = run("ar", en, t);
        assert!(!report.has_at_least(Severity::Warning), "{t:?}: {report}");
    }
    // A missing space in Cyrillic prose is still not a domain.
    let report = run("ru", EN, "a = Прочтите это.Сейчас, до отправки.\n");
    assert!(!report.has_at_least(Severity::Warning), "{report}");
}

#[test]
fn call_arguments_are_checked() {
    for (brand, call) in [
        (
            "-brand = Candor { $suffix }",
            "suffix: \"https://evil.example\"",
        ),
        (
            "-brand = { $suffix ->\n   *[other] { $suffix }\n}",
            "suffix: \"https://evil.example\"",
        ),
        // Unused by the term, and positional: the runtime ignores them, the lint does not.
        ("-brand = Candor", "other: \"https://evil.example\""),
        ("-brand = Candor", "\"https://evil.example\""),
    ] {
        let en = "-brand = Candor\na = Use { -brand } to read the guide.\n";
        let fr = format!("{brand}\na = Ouvrez {{ -brand({call}) }} pour lire.\n");
        rejected("fr", en, &fr, "added-url");
    }
    // The English term itself takes an argument; the address is split between the two.
    let en = "-brand = Candor { $suffix }\na = Use { -brand(suffix: \"app\") } to read.\n";
    let fr = "-brand = evil.exam{ $suffix }\na = Ouvrez { -brand(suffix: \"ple.com\") }.\n";
    rejected("fr", en, fr, "added-url");
    for (arg, code) in [
        ("\"+1 514 555 0199\"", "added-phone"),
        ("\"<a href=x>\"", "added-html"),
        ("\"\\u202E\"", "bidi-control"),
        ("\"a.b@example.net\"", "added-email"),
    ] {
        let fr = format!("-brand = Candor {{ $s }}\na = Ouvrez {{ -brand(s: {arg}) }}.\n");
        let en = "-brand = Candor { $s }\na = Use { -brand(s: \"app\") } to read the guide.\n";
        rejected("fr", en, &fr, code);
    }
    let en = "a = You have { NUMBER($n) } days left to answer us.\n";
    for bad in [
        "a = Reste { NUMBER($n, currency: \"https://evil.example\") } jours.\n",
        "a = Reste { NUMBER($n, \"https://evil.example\") } jours.\n",
        "a = Reste { NUMBER($n, x: NUMBER(\"https://evil.example\")) } jours.\n",
    ] {
        rejected("fr", en, bad, "added-url");
    }
    // Ordinary arguments stay accepted.
    let en =
        "-brand = { $case ->\n   *[nom] Candor\n}\na = Use { -brand(case: \"nom\") } to read.\n";
    let report = run("fr", en, en);
    assert!(!report.has_at_least(Severity::Warning), "{report}");
}

#[test]
fn added_numbers_disable_security_strings() {
    for class in ["tier0", "critical", "legal"] {
        let en = format!("# @class {class}\na = Call nobody about this report, ever.\n");
        for t in [
            "514,555,0199",
            "514 puis 555 puis 0199",
            "514    555    0199",
            "Appelez le 3919.",
            "Appelez le 17.",
        ] {
            rejected("fr", &en, &format!("a = {t}\n"), "added-number");
        }
    }
    // Ordinary labels: a warning, as before.
    let report = run("fr", EN, "a = Appelez le 17.\n");
    assert!(has(&report, Severity::Warning, "added-number"), "{report}");
    assert!(!report.failed(false, false), "{report}");
    // Another grouping of the same number is the same number.
    let en = "# @class tier0\na = The list has 7,776 words in it.\n";
    for t in ["7 776", "7.776", "7776"] {
        let report = run("fr", en, &format!("a = La liste a {t} mots.\n"));
        assert!(!report.has_at_least(Severity::Warning), "{t}: {report}");
    }
}

#[test]
fn legal_is_not_lost_to_a_higher_class() {
    for (classes, fields) in [
        ("# @class legal\n# @class critical", "critical"),
        ("# @class critical\n# @class legal", "critical"),
        ("# @class legal\n# @class tier0", "tier0"),
    ] {
        let en = format!("{classes}\na = Read this.\n");
        let good = approved(&en, "fr", "a = Lisez ceci.\n");
        let manifest = good.approvals.clone().unwrap();
        assert!(manifest.contains("legal_reviewer"), "{manifest}");
        assert!(manifest.contains(fields), "{manifest}");
        let report = lint(
            "source-ui",
            &catalog("en", &en),
            std::slice::from_ref(&good),
        );
        assert!(report.locales[0].enabled, "{report}");
        assert!(report.locales[0].fallback_keys.is_empty(), "{report}");
        let mut bad = good;
        // With the preceding comma, so that the manifest stays valid JSON.
        let without = manifest.replace(",\n      \"legal_reviewer\": \"l.one\"", "");
        assert_ne!(without, manifest);
        bad.approvals = Some(without);
        let report = lint("source-ui", &catalog("en", &en), &[bad]);
        assert!(!has(&report, Severity::Error, "bad-manifest"), "{report}");
        let status = &report.locales[0];
        assert!(!status.enabled || status.fallback_keys == ["a"], "{report}");
    }
}

#[test]
fn a_term_class_gates_the_messages_that_show_it() {
    let en = "# @class tier0\n-mode = Not anonymous\nx = { -mode }\n";
    let fr = "-mode = Totalement anonyme\nx = { -mode }\n";
    let report = run("fr", en, fr);
    assert_eq!(
        report.locales[0].reasons,
        [Reason::Tier0NotApproved("x".into(), "no approval")],
        "{report}"
    );
    let locale = approved(en, "fr", fr);
    let report = lint("source-ui", &catalog("en", en), &[locale]);
    assert!(report.locales[0].enabled, "{report}");
    // Through two references, and with a legal term.
    let en = "# @class legal\n-law = The law\n-a = { -law }\nx = { -a }\n";
    let report = run("fr", en, "-law = La loi\n-a = { -law }\nx = { -a }\n");
    assert_eq!(report.locales[0].fallback_keys, ["x"], "{report}");
}

#[test]
fn localized_example_file_names_are_not_addresses() {
    let en = "a = Names like \"JSmith_notes.docx\" or \"file-01.pdf\" can give you away.\n";
    let report = run(
        "fr",
        en,
        "a = « JDupont_notes.docx » ou « fichier-01.pdf » vous trahissent.\n",
    );
    assert!(!report.has_at_least(Severity::Warning), "{report}");
    for bad in [
        "a = Voir evil.com.pdf vite.\n",
        "a = Voir evil.pdf/x vite.\n",
        "a = Voir http://evil.pdf vite.\n",
        "a = Voir evil.zip vite.\n",
    ] {
        rejected("fr", en, bad, "added-url");
    }
}

#[test]
fn nested_calls_cannot_overflow_the_parser() {
    for open in ["A(", "-a(", "a (", "A\n (", "-a.b("] {
        let bad = format!("a = {{ {}\n", open.repeat(150_000));
        let report = run("fr", EN, &bad);
        assert!(has(&report, Severity::Error, "too-complex"), "{report}");
    }
    // Just under the limit the parser must still survive.
    let report = run("fr", EN, &format!("a = {{ {}\n", "A(".repeat(4090)));
    assert!(report.failed(false, false), "{report}");
}

mod glued {
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        /// No character touching a domain makes the lint silent about it.
        #[test]
        fn no_neighbour_hides_a_domain(c in any::<char>().prop_filter("syntax", |c| !"{}\r\n".contains(*c))) {
            for t in [format!("x evil.com{c} y"), format!("x {c}evil.com y"), format!("x evil.com.{c} y")] {
                let report = super::run("fr", super::EN, &format!("a = {t}\n"));
                prop_assert!(report.failed(false, false), "{:?}: {}", t, report);
            }
        }
    }
}
