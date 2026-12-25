// SPDX-License-Identifier: AGPL-3.0-or-later
//! Command line parsing and exit status.

// Test helpers may panic: a failing test should.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use candor_i18n_lint::cli::{CANNOT_CHECK, FAILED, PASSED, execute, parse};

fn run(args: &[&str]) -> (u8, String) {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    let args: Vec<String> = args.iter().map(|a| a.replace("FIX/", root)).collect();
    execute(&parse(&args).expect("arguments"))
}

#[test]
fn exit_status() {
    let (status, text) = run(&["--catalogs", "FIX/clean", "--strict"]);
    assert_eq!(status, PASSED, "{text}");
    let (status, _) = run(&["--catalogs", "FIX/clean", "--require-enabled"]);
    assert_eq!(status, FAILED);
    let (status, text) = run(&["--catalogs", "FIX/hostile"]);
    assert_eq!(status, FAILED);
    assert!(text.contains("locale fr: DISABLED"), "{text}");
}

#[test]
fn unreadable_input_is_not_a_pass() {
    for args in [
        vec!["--catalogs", "FIX/nope"],
        vec!["--catalogs", "FIX/clean/en"],
        vec!["--catalogs", "FIX/clean", "--source", "de"],
        // Not a directory of <locale>.json files.
        vec!["--catalogs", "FIX/clean", "--approvals", "FIX/clean"],
        vec!["--strict"],
    ] {
        let (status, text) = run(&args);
        assert_eq!(status, CANNOT_CHECK, "{args:?}: {text}");
    }
}

#[test]
fn skeleton_approves_nothing() {
    let (status, text) = run(&[
        "--catalogs",
        "FIX/clean",
        "--skeleton",
        "fr",
        "--report",
        "unused",
    ]);
    assert_eq!(status, PASSED);
    assert!(text.contains(r#""key": "warn-network""#), "{text}");
    assert!(text.contains(r#""reviewers": []"#), "{text}");
    assert!(!text.contains("guide-year"), "ui strings need no approval");
}

#[test]
fn usage_errors() {
    for args in [
        vec!["--unknown", "x"],
        vec!["--catalogs"],
        vec!["--catalogs", "x", "--skeleton", "fr"],
    ] {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        assert!(parse(&args).is_none(), "{args:?}");
    }
}
