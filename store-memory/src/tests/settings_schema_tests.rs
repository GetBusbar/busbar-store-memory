// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings schema (D_SCHEMA) and `settle` (what `open` runs) must give one verdict on every
//! bag, and the schema must cover every shape `settle` accepts (IF §7.2 round 31: an older bag included).

use crate::door::SETTINGS_SCHEMA;
use crate::migrate::settle;

#[test]
fn the_schema_and_open_agree_on_every_bag() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("a valid settings schema");
    let cases: &[(&str, bool)] = &[
        (r#"{}"#, true),
        (r#"null"#, true),
        (r#"{"input_budget_bytes":1}"#, true),
        (r#"{"input_budget_bytes":0}"#, false),
        (r#"{"input_budget_bytes":-1}"#, false),
        (r#"{"input_budget_bytes":"1"}"#, false),
        (r#"{"input_budget_bytes":null}"#, false),
        (r#"{"input_budget_bytes":1.5}"#, false),
        // A whole number written with a fraction is the schema's integer, and open reads it.
        (r#"{"input_budget_bytes":4096.0}"#, true),
        // A 1.5.x bag: 1.5.5 never read it, so every key is accepted and dropped on open.
        (r#"{"token":null}"#, true),
        (r#"{"token":{"env":"EXAMPLE_TOKEN"}}"#, true),
        (r#"{"token":[]}"#, true),
        (r#"{"unknown":0}"#, true),
        (r#"[]"#, false),
        (r#""""#, false),
    ];
    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        assert_eq!(settle(text.as_bytes()).is_ok(), accepted, "open: {text}");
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
