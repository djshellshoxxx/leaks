// SPDX-License-Identifier: AGPL-3.0-or-later
//! Drift gate (ST-167): the generated code must equal tools/constants.json.
//! Fails on any changed, added, removed, reordered or re-typed entry, and on any
//! byte of `generated.rs` that the registry does not produce.
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

mod expected;

use candor_limits::{Entry, REGISTRY, Value};
use serde_json::Value as Json;

const REGISTRY_JSON: &str = include_str!("../../../tools/constants.json");
const COMMITTED: &str = include_str!("../src/generated.rs");
const LIB_RS: &str = include_str!("../src/lib.rs");
const TYPES_RS: &str = include_str!("../src/types.rs");

fn json_str<'a>(entry: &'a Json, key: &str) -> &'a str {
    entry[key]
        .as_str()
        .unwrap_or_else(|| panic!("registry entry lacks string field {key}"))
}

fn assert_matches(json: &Json, entry: &Entry) {
    let name = json_str(json, "name");
    assert_eq!(entry.name, name, "name order or spelling drifted");
    assert_eq!(entry.unit, json_str(json, "unit"), "unit of {name}");
    assert_eq!(
        entry.owner_doc,
        json_str(json, "owner_doc"),
        "owner_doc of {name}"
    );
    assert_eq!(entry.adr, json_str(json, "adr"), "adr of {name}");
    let raw = json_str(json, "value");
    match entry.value {
        Value::Int(n) => assert_eq!(n.to_string(), raw, "value of {name}"),
        Value::Text(text) => {
            assert_eq!(text, raw, "value of {name}");
            assert!(
                raw.parse::<u64>().is_err(),
                "{name} must be an Int constant"
            );
        }
    }
}

#[test]
fn generated_registry_matches_json() {
    let doc: Json = serde_json::from_str(REGISTRY_JSON).expect("constants.json parses");
    let items = doc.as_array().expect("constants.json is an array");
    assert_eq!(items.len(), REGISTRY.len(), "entry count drifted");
    for (json, entry) in items.iter().zip(REGISTRY.iter()) {
        assert_matches(json, entry);
    }
}

#[test]
fn registry_names_are_unique() {
    let mut names: Vec<&str> = REGISTRY.iter().map(|entry| entry.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), REGISTRY.len());
}

/// Public consts, their values and doc lines, not only the `REGISTRY` rows.
#[test]
fn committed_file_is_exactly_what_the_registry_renders() {
    let doc: Json = serde_json::from_str(REGISTRY_JSON).expect("constants.json parses");
    let want = expected::render(&doc);
    for (line, (got, want)) in (1_usize..).zip(COMMITTED.lines().zip(want.lines())) {
        assert_eq!(
            got, want,
            "generated.rs line {line} drifted; run scripts/gen_constants.py"
        );
    }
    assert!(
        COMMITTED == want,
        "generated.rs length drifted; run scripts/gen_constants.py"
    );
}

/// No constant can enter the public API beside the generated file.
#[test]
fn hand_written_sources_declare_no_constants() {
    let code: Vec<&str> = LIB_RS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect();
    assert_eq!(
        code,
        [
            "#[rustfmt::skip]",
            "mod generated;",
            "mod types;",
            "pub use generated::*;",
            "pub use types::{Entry, Value};",
        ]
    );
    for line in TYPES_RS.lines().map(str::trim) {
        let item = line
            .trim_start_matches("pub(crate) ")
            .trim_start_matches("pub ");
        assert!(
            !item.starts_with("const ") && !item.starts_with("static "),
            "hand-written constant in types.rs: {line}"
        );
    }
}

/// A new registry field must not be dropped silently on the way to Rust.
#[test]
fn registry_has_no_unmapped_fields() {
    let doc: Json = serde_json::from_str(REGISTRY_JSON).expect("constants.json parses");
    for entry in doc.as_array().expect("constants.json is an array") {
        for key in entry.as_object().expect("entry is an object").keys() {
            assert!(
                expected::KNOWN_FIELDS.contains(&key.as_str()),
                "unmapped registry field {key} in {}",
                json_str(entry, "name")
            );
        }
    }
}

/// Parsed numbers must rebuild the registry text they came from, and a time or
/// size constant must carry its unit in its name.
#[test]
fn parsed_constants_rebuild_the_registry_text() {
    use candor_limits as l;
    assert_eq!(
        format!(
            "t={}, p={}",
            l::SOURCE_KDF_ARGON2ID_T_P_ITERATIONS,
            l::SOURCE_KDF_ARGON2ID_T_P_LANES
        ),
        l::SOURCE_KDF_ARGON2ID_T_P
    );
    assert_eq!(
        format!(
            "{}.{:02}",
            l::ATTACHMENT_PADDING_RATIO_NUM / l::ATTACHMENT_PADDING_RATIO_DEN,
            l::ATTACHMENT_PADDING_RATIO_NUM % l::ATTACHMENT_PADDING_RATIO_DEN
        ),
        l::ATTACHMENT_PADDING_RATIO
    );
    assert_eq!(
        format!("≤{}", l::ERASURE_VAULT_BACKUP_RETENTION_MAX_DAYS),
        l::ERASURE_VAULT_BACKUP_RETENTION
    );
    assert_eq!(
        format!("<{}", l::NEW_MEMBER_KEY_WARNING_BELOW_DAYS),
        l::NEW_MEMBER_KEY_WARNING
    );
    assert_eq!(
        format!(
            "≥{} (≥{} external)",
            l::WITNESS_COSIGNATURES_MIN,
            l::WITNESS_COSIGNATURES_MIN_EXTERNAL
        ),
        l::WITNESS_COSIGNATURES
    );
    assert_eq!(
        format!(
            "{}–{}",
            l::DELAYED_DELIVERY_RANGE_LOW_DAYS,
            l::DELAYED_DELIVERY_RANGE_HIGH_DAYS
        ),
        l::DELAYED_DELIVERY_RANGE
    );
    assert_eq!(
        format!("≤{}", l::REPLY_HEADER_DIGEST_RETENTION_MAX_HOURS),
        l::REPLY_HEADER_DIGEST_RETENTION
    );
    assert_eq!(
        format!("≥{}", l::TRIAGE_SET_MIN_MEMBERS_MIN),
        l::TRIAGE_SET_MIN_MEMBERS
    );
    assert_eq!(
        format!("≥{}", l::EMERGENCY_RELEASE_COOLING_MIN_HOURS),
        l::EMERGENCY_RELEASE_COOLING
    );
    let sized: [u64; 3] = [
        l::STREAM_CHUNK_KIB,
        l::UPLOAD_PER_FILE_CAP_GIB,
        l::SOURCE_KDF_ARGON2ID_MEMORY_MIB,
    ];
    assert!(sized.iter().all(|value| *value > 0));
}
