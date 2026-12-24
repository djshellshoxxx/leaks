// SPDX-License-Identifier: AGPL-3.0-or-later
//! IMP-RM6-001 / I18N-006: hostile translations are rejected, legitimate ones are not.

// Test helpers may panic: a failing test should.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use candor_i18n_lint::{LocaleInput, Report, Severity, SourceFile, lint};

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

fn codes(report: &Report, floor: Severity) -> Vec<&str> {
    let mut v: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity >= floor)
        .map(|f| f.code)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

const EN: &str = "a = Please read the safety guide before you send anything.\n";

#[track_caller]
fn rejects(tag: &str, translation: &str, code: &str) {
    let report = run(tag, EN, &format!("a = {translation}\n"));
    assert!(
        codes(&report, Severity::Error).contains(&code),
        "{translation:?}: expected {code}, got\n{report}"
    );
    assert!(report.failed(false, false));
    assert!(report.locales.iter().all(|l| !l.enabled));
}

#[track_caller]
fn accepts(tag: &str, english: &str, translation: &str) {
    let report = run(tag, english, translation);
    assert_eq!(
        codes(&report, Severity::Warning),
        Vec::<&str>::new(),
        "{translation:?}\n{report}"
    );
}

#[test]
fn added_urls() {
    for t in [
        "Lisez http://example.com/x avant.",
        "Lisez HTTPS://Example.COM avant.",
        "Lisez www.example.com avant.",
        "Lisez example.com avant.",
        "Lisez evil.example.co.uk/path avant.",
        "Lisez mailto:someone avant.",
        "Lisez tel:5550100 avant.",
        "Lisez javascript:alert(1) avant.",
        "Lisez 192.168.10.12 avant.",
        // Defanged, look-alike and hidden forms.
        "Lisez hxxp://example avant.",
        "Lisez example[.]com avant.",
        "Lisez example (dot) com avant.",
        "Lisez ｅｘａｍｐｌｅ．ｃｏｍ avant.",
        "Lisez exam\u{200B}ple.com avant.",
        "Lisez exam\u{AD}ple.com avant.",
        "Lisez example․com avant.",
        "Lisez http∶//example avant.",
        "Lisez пример.рф avant.",
        "Lisez xn--e1afmkfd.xn--p1ai avant.",
        // Split across literals.
        "Lisez {\"exam\"}{\"ple.co\"}m avant.",
        "Lisez exam{\"\"}ple{\"\\u002E\"}com avant.",
        "Lisez {\"\\U00002E\"}example{\"\\u002E\"}com avant.",
    ] {
        rejects("fr", t, "added-url");
    }
    rejects("ja", "詳しくはevil.comを見てください。", "added-url");
    rejects("ja", "詳しくは見てevil。comを。", "added-url");
}

#[test]
fn added_onion() {
    let v3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";
    assert_eq!(v3.len(), 56);
    rejects(
        "fr",
        "Allez sur exampleexample.onion maintenant.",
        "added-onion",
    );
    rejects(
        "fr",
        "Allez sur exampleexample[.]onion maintenant.",
        "added-onion",
    );
    rejects("fr", &format!("Allez sur {v3} maintenant."), "added-onion");
    rejects("fr", "Allez sur exampleexample.оniоn vite.", "added-onion");
}

#[test]
fn added_contacts_and_markup() {
    rejects("fr", "Écrivez à a.b@example.org vite.", "added-email");
    rejects(
        "fr",
        "Écrivez à a.b(at)example(dot)org vite.",
        "added-email",
    );
    rejects("fr", "Écrivez à a.b＠example.org vite.", "added-email");
    rejects("fr", "Écrivez à @helpdesk vite.", "added-handle");
    rejects("fr", "Appelez le 555 010 0199 vite.", "added-phone");
    rejects("fr", "Appelez le +44 20 7946 vite.", "added-phone");
    rejects("fr", "Appelez le (555) 010-0199.", "added-phone");
    rejects("ar", "اتصل على ٥٥٥٠١٠٠١٩٩ الآن.", "added-phone");
    rejects("fr", "Appelez le ５５５０１００１９９.", "added-phone");
    rejects("fr", "Lisez <b>le guide</b> avant.", "added-html");
    rejects("fr", "Lisez <img src=x> le guide.", "added-html");
    rejects("fr", "Lisez &lt;le guide&gt; avant.", "added-html");
    rejects("fr", "Lisez &#60; le guide avant.", "added-html");
    rejects("fr", "Lisez ＜script＞ avant.", "added-html");
}

#[test]
fn attacks_hidden_in_variants_terms_and_attributes() {
    // Only one plural branch is poisoned.
    let en = "a = { $n ->\n    [one] Wait a day.\n   *[other] Wait some days.\n}\n";
    let bad = "a = { $n ->\n    [one] evil.example.com\n   *[other] Attendez.\n}\n";
    assert!(codes(&run("fr", en, bad), Severity::Error).contains(&"added-url"));
    // Split between two selectors.
    let en = "a = Some long enough English sentence here.\n";
    let bad = "a = { $n ->\n   *[other] evil.exam\n}{ $n ->\n   *[other] ple.com\n}\n";
    assert!(codes(&run("fr", en, bad), Severity::Error).contains(&"added-url"));
    // Split across a translator-defined term.
    let bad = "-x = ple.com\na = Voir exam{ -x } vite.\n";
    let report = run("fr", en, bad);
    for code in ["added-url", "extra-key", "placeable-added"] {
        assert!(codes(&report, Severity::Error).contains(&code), "{report}");
    }
    // In an attribute the English message does not have.
    let report = run("fr", en, "a = Texte.\n    .title = evil.example.com\n");
    for code in ["added-url", "shape-changed"] {
        assert!(codes(&report, Severity::Error).contains(&code), "{report}");
    }
}

#[test]
fn bidi_invisible_and_confusable_smuggling() {
    for t in [
        "Lisez \u{202E}ediug el\u{202C} avant.",
        "Lisez \u{2067}le guide\u{2069} avant.",
        "Lisez {\"\\u202E\"}le guide avant.",
    ] {
        rejects("fr", t, "bidi-control");
    }
    rejects("ar", "اقرأ \u{202E}الدليل\u{202C}.", "bidi-control");
    rejects("fr", "Lisez\u{200F} le guide.", "bidi-mark");
    for t in [
        "Lisez le gui\u{200B}de avant.",
        "Lisez le gui\u{200D}de avant.",
        "Lisez le guide\u{FEFF} avant.",
        "Lisez le guide\u{E0041}\u{E0042} avant.",
        "Lisez le guide\u{FE01} avant.",
        "Lisez le guide {\"\\{\"} avant.",
    ] {
        rejects("fr", t, "invisible-char");
    }
    rejects("fr", "Lisez le guide\u{0007} avant.", "control-char");
    rejects("fr", "Lisez le gu\u{0456}de avant.", "mixed-script");
    rejects("ru", "Откройте T\u{043E}r и прочтите.", "mixed-script");
    rejects(
        "fr",
        "Lisez \u{0441}\u{043E}\u{0440} avant.",
        "foreign-script",
    );
    rejects("fr", "Lisez 𝗴𝘂𝗶𝗱𝗲 avant.", "lookalike-char");
    rejects("ja", "ｇｕｉｄｅを読んでください。", "lookalike-char");
}

#[test]
fn whole_word_imitation_of_a_product_name() {
    // All-Cyrillic "Тор" in a Cyrillic locale: no script mixing, still an imitation.
    let report = run(
        "ru",
        "a = Open Tor to read the guide.\n",
        "a = Откройте \u{0422}\u{043E}\u{0433}.\n",
    );
    assert!(
        codes(&report, Severity::Error).contains(&"confusable-term"),
        "{report}"
    );
}

#[test]
fn placeable_parity() {
    let en = "a = Only { $custodian } can open it, for { $org }.\n";
    for (bad, code) in [
        (
            "a = Seul { $custodian } peut l'ouvrir.\n",
            "placeable-removed",
        ),
        (
            "a = Seul { $custodian } peut, pour { $org } et { $evil }.\n",
            "placeable-added",
        ),
        (
            "a = Seul { $custodan } peut, pour { $org }.\n",
            "placeable-added",
        ),
        (
            "a = Seul { NUMBER($custodian) } peut, pour { $org }.\n",
            "placeable-added",
        ),
        (
            "a = Seul { $custodian } peut, pour { $org }. { b }\nb = x\n",
            "placeable-added",
        ),
        (
            "a = Seul { $custodian } peut, pour { -nope }.\n",
            "unresolved-reference",
        ),
        // A selector cannot swallow a value.
        (
            "a = Seul { $custodian } peut { $org ->\n   *[other] ici\n}.\n",
            "placeable-removed",
        ),
    ] {
        let report = run("fr", en, bad);
        assert!(
            codes(&report, Severity::Error).contains(&code),
            "{bad:?}: {report}"
        );
    }
    accepts(
        "fr",
        en,
        "a = Pour { $org }, seul { $custodian } peut l'ouvrir.\n",
    );
}

#[test]
fn plural_branches_may_omit_the_number_only_for_exact_keys() {
    let en = "a = { $n ->\n    [one] { $n } day left.\n   *[other] { $n } days left.\n}\n";
    accepts(
        "fr",
        en,
        "a = { $n ->\n    [one] Un jour.\n   *[other] { $n } jours.\n}\n",
    );
    let report = run(
        "fr",
        en,
        "a = { $n ->\n    [one] { $n } jour.\n   *[other] des jours.\n}\n",
    );
    assert!(
        codes(&report, Severity::Error).contains(&"placeable-removed"),
        "{report}"
    );
}

#[test]
fn length_limit_is_two_and_a_half_times() {
    let en = "a = 1234567890\n";
    accepts("fr", en, &format!("a = {}\n", "x".repeat(25)));
    let report = run("fr", en, &format!("a = {}\n", "x".repeat(26)));
    assert_eq!(codes(&report, Severity::Error), ["too-long"], "{report}");
    // White space runs, decomposed accents and placeables do not count.
    accepts("fr", en, &format!("a = {}\n", "e\u{301}".repeat(25)));
    accepts(
        "fr",
        en,
        &format!("a = {}   {}\n", "x".repeat(12), "x".repeat(12)),
    );
    // A message that is only a value may not gain text.
    let report = run("fr", "a = { $org }\n", "a = { $org } now call us\n");
    assert_eq!(codes(&report, Severity::Error), ["too-long"], "{report}");
}

#[test]
fn addresses_of_the_source_may_be_kept_but_not_changed() {
    let en = "a = Read https://example.org/help or mail help@example.org, code 555 010 0199.\n";
    accepts(
        "fr",
        en,
        "a = Lisez https://example.org/help, écrivez à help@example.org, code 555 010 0199.\n",
    );
    for bad in [
        "a = Lisez https://example.org/help.evil.example.net ou help@example.org.\n",
        "a = Lisez https://example.org/help?x=1 ou help@example.org.\n",
        "a = Écrivez à help@example.org.evil.example.net.\n",
        "a = Écrivez à help@ex\u{0430}mple.org.\n",
        "a = Code 555 010 0198.\n",
    ] {
        let report = run("fr", en, bad);
        assert!(report.failed(false, false), "{bad:?}: {report}");
    }
}

#[test]
fn numbers_are_a_strict_warning() {
    let report = run("fr", EN, "a = Lisez le guide avant le 911.\n");
    assert!(!report.failed(false, false), "{report}");
    assert!(report.failed(true, false), "{report}");
    assert_eq!(codes(&report, Severity::Warning), ["added-number"]);
}

#[test]
fn missing_stale_and_broken_entries() {
    let en = "# @class tier0\na = One.\nb = Two.\n";
    let report = run("fr", en, "c = Trois.\n");
    let missing: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == "missing-key")
        .map(|f| (f.key.as_str(), f.severity))
        .collect();
    assert_eq!(missing, [("a", Severity::Warning), ("b", Severity::Info)]);
    assert!(codes(&report, Severity::Error).contains(&"extra-key"));
    for (bad, code) in [
        ("a = { \n", "parse-error"),
        ("a = Un.\na = Autre.\n", "duplicate-key"),
    ] {
        let report = run("fr", en, bad);
        assert!(codes(&report, Severity::Error).contains(&code), "{report}");
    }
}

#[test]
fn source_problems_disable_every_locale() {
    for (en, code) in [
        ("# @class teir0\na = One.\n", "unknown-class"),
        ("# @class tier0\n\n\n\na = One.\n", "detached-class"),
        ("a = One \u{202E}two.\n", "bidi-control"),
        ("", "empty-source"),
    ] {
        let report = run("fr", en, "a = Un.\n");
        assert!(codes(&report, Severity::Error).contains(&code), "{report}");
        assert!(report.locales.iter().all(|l| !l.enabled), "{report}");
    }
}

#[test]
fn resource_limits_fail_closed_without_crashing() {
    let en = "a = One.\n";
    let nested = format!("a = {}1{}\n", "{".repeat(4000), "}".repeat(4000));
    let unterminated = format!("a = {}\n", "{".repeat(4096));
    let too_many = format!("a = {}\n", "{".repeat(100_000));
    let select = "{ $n ->\n    [one] a\n   *[other] b\n}";
    let explosive = format!("a = {}\n", select.repeat(40));
    let cycle = "-x = { -y }\n-y = { -x }\na = { -x }\n".to_owned();
    for bad in [nested, unterminated, too_many, explosive, cycle] {
        let report = run("fr", en, &bad);
        assert!(report.failed(false, false), "{report}");
    }
}

#[test]
fn echoed_content_is_escaped() {
    let report = run(
        "fr",
        EN,
        "a = Lisez http://example.com/\u{1b}[31m\u{202E}::error::x avant.\n",
    );
    let text = report.to_string();
    assert!(
        text.chars()
            .all(|c| c == '\n' || c == ' ' || c.is_ascii_graphic()),
        "{text:?}"
    );
    assert!(text.lines().all(|l| !l.starts_with("::")), "{text}");
}

mod no_panic {
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn any_translation_is_handled(t in "([a-z .@:/<>&;#{}\\[\\]()$*>\"\\\\\n\t=+0-9-]|\\PC){0,200}") {
            let report = super::run("fr", super::EN, &format!("a = {t}\n"));
            let _ = report.to_string();
        }
    }
}

#[test]
fn literal_object_replacement_is_not_a_placeable() {
    rejects("fr", "Lisez le guide \u{FFFC}\u{FFFC}.", "invisible-char");
    rejects("fr", "Lisez le guide {\"\\uFFFC\"}.", "invisible-char");
    rejects("fr", "Lisez le guide \u{FDD0}.", "invisible-char");
}

#[test]
fn path_after_a_bare_domain_is_part_of_the_address() {
    let en = "a = Read example.org/help today.\n";
    accepts("fr", en, "a = Lisez example.org/help.\n");
    for bad in [
        "a = Lisez example.org/evil.\n",
        "a = Lisez example.org/help/evil.\n",
        "a = Lisez example.org?x=evil.\n",
        "a = Lisez example.org:8443.\n",
    ] {
        let report = run("fr", en, bad);
        assert!(
            codes(&report, Severity::Error).contains(&"added-url"),
            "{bad:?}: {report}"
        );
    }
}

#[test]
fn sentence_punctuation_does_not_change_an_address() {
    let en = "a = Write to help@example.org.\n";
    accepts("fr", en, "a = Écrivez à help@example.org !\n");
    accepts("ja", en, "a = help@example.orgに書いてください。\n");
}

#[test]
fn empty_translation_is_rejected() {
    rejects("fr", "{\"\"}", "empty-translation");
    rejects("fr", "{\" \"}", "empty-translation");
}

#[test]
fn oversized_string_is_rejected() {
    rejects("fr", &"a://".repeat(20_000), "too-complex");
}
