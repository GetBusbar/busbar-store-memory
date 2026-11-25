// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings schema (D_SCHEMA) and `settle` (what `open` runs) must give one verdict on every
//! bag, and the schema must cover every shape `settle` accepts (IF §7.2 round 31: an older bag included).

use crate::door::SETTINGS_SCHEMA;
use crate::migrate::{budget_floor, settle};

#[test]
fn the_schema_and_open_agree_on_every_bag() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("a valid settings schema");
    let cases: &[(&str, bool)] = &[
        (r#"{}"#, true),
        (r#"null"#, true),
        (r#"{"input_budget_bytes":1}"#, false),
        (r#"{"input_budget_bytes":16777215}"#, false),
        (r#"{"input_budget_bytes":16777216}"#, true),
        (r#"{"input_budget_bytes":0}"#, false),
        (r#"{"input_budget_bytes":-1}"#, false),
        (r#"{"input_budget_bytes":"1"}"#, false),
        (r#"{"input_budget_bytes":null}"#, false),
        (r#"{"input_budget_bytes":1.5}"#, false),
        // A whole number written with a fraction is the schema's integer, and open reads it.
        (r#"{"input_budget_bytes":16777216.0}"#, true),
        // A 1.5.x bag: 1.5.5 never read it, so every key is accepted and dropped on open.
        (r#"{"token":null}"#, true),
        (r#"{"token":{"env":"EXAMPLE_TOKEN"}}"#, true),
        (r#"{"token":[]}"#, true),
        (r#"{"unknown":0}"#, true),
        // u1: a 1.5.x bag's budget under max_out is dropped at settle, so the upgraded bag opens and the schema
        // accepts it; at max_out it is kept.
        (r#"{"token":"x","input_budget_bytes":1}"#, true),
        (r#"{"token":"x","input_budget_bytes":16777216}"#, true),
        (r#"{"token":"x","input_budget_bytes":0}"#, false),
        (r#"[]"#, false),
        (r#""""#, false),
    ];
    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        // What `open` runs: settle, then the floor (B1); `check` runs the same (k1).
        let opens = settle(text.as_bytes()).and_then(|s| budget_floor(s.budget));
        assert_eq!(opens.is_ok(), accepted, "open: {text}");
    }
    // Blank settings are "none" for open; the schema never sees them (core hands it the parsed bag).
    assert!(settle(b"").is_ok());
}

#[test]
fn the_schema_declares_only_the_input_budget() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    assert_eq!(
        schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["input_budget_bytes"]
    );
}

/// s1 (designer 1, STORE-ATOMIC-POINTS 21:44): the schema's minimum for `input_budget_bytes` equals `max_out`, pinned to
/// the const `open`'s floor reads. It is stated for a current bag (one holding only `input_budget_bytes`); a 1.5.x
/// bag keeps the positive minimum, because settle drops its budget under `max_out` and the upgraded bag opens (u1),
/// and core validates the bag against this schema before `open`.
#[test]
fn the_schema_minimum_for_a_current_bag_is_max_out() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    assert_eq!(
        schema["then"]["properties"]["input_budget_bytes"]["minimum"],
        serde_json::json!(crate::engine::OUT_MAX),
        "a current bag's input_budget_bytes minimum is max_out"
    );
    assert_eq!(
        schema["if"],
        serde_json::json!({"propertyNames": {"const": "input_budget_bytes"}}),
        "the max_out minimum binds every bag that holds only the budget"
    );
}
