// SPDX-License-Identifier: AGPL-3.0-or-later
//! Drift gate (ST-167): the generated registry must equal tools/constants.json.
//! Fails on any changed, added, removed, reordered or re-typed entry.
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use candor_limits::{Entry, REGISTRY, Value};
use serde_json::Value as Json;

const REGISTRY_JSON: &str = include_str!("../../../tools/constants.json");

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
