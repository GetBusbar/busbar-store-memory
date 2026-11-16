// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use serde_json::json;

#[test]
fn ignored_token_is_removed_without_resolving_or_disclosing_its_value() {
    for token in [
        json!("private-token-sentinel"),
        json!({"env": "UNAVAILABLE_MEMORY_TOKEN_SENTINEL"}),
        json!(null),
        json!(["arbitrary-old-value"]),
    ] {
        let answer = MemoryMigration::migrate(json!({"token": token}), "1.5.5");
        assert_eq!(
            answer,
            Migrated::new(
                json!({}),
                vec!["removed settings.token: the memory store never used this setting".into()],
                Vec::new()
            )
        );
        let repeated = MemoryMigration::migrate(json!({}), "1.5.5");
        assert_eq!(repeated, Migrated::unchanged(json!({})));
    }
}

#[test]
fn migration_does_not_echo_values_and_a_current_bag_keeps_other_settings() {
    let answer = MemoryMigration::migrate(
        json!({"token": "discarded-secret", "other": {"token": "retained-secret"}}),
        "1.5.5",
    );
    assert_eq!(answer.report.len(), 2);
    assert!(answer.report.iter().all(|line| !line.contains("secret")));
    assert!(answer.needs.is_empty());
    let current = json!({"token": "kept", "other": {"token": "retained-secret"}});
    assert_eq!(
        MemoryMigration::migrate(current.clone(), "1.6.0"),
        Migrated::unchanged(current)
    );
}

#[test]
fn settings_without_token_are_unchanged() {
    for settings in [json!({}), json!(null), json!({"other": 1}), json!([])] {
        assert_eq!(
            MemoryMigration::migrate(settings.clone(), "1.6.0"),
            Migrated::unchanged(settings)
        );
    }
}

fn line(key: &str) -> String {
    format!("removed settings.{key}: the memory store never used this setting")
}

fn sorted(mut lines: Vec<String>) -> Vec<String> {
    lines.sort();
    lines
}

#[test]
fn a_1_5_5_bag_drops_every_key_with_one_report_line_each() {
    // 1.5.5 never read the bag, so every key goes, not only `token`.
    let answer = MemoryMigration::migrate(json!({"token": "x"}), "1.5.5");
    assert_eq!(
        answer,
        Migrated::new(json!({}), vec![line("token")], Vec::new())
    );

    let answer = MemoryMigration::migrate(
        json!({"token": "x", "input_budget_bytes": 4096, "other": {"nested": "secret-sentinel"}}),
        "1.5.5",
    );
    assert_eq!(answer.report.len(), 3);
    assert_eq!(
        sorted(answer.report.clone()),
        sorted(vec![
            line("token"),
            line("input_budget_bytes"),
            line("other")
        ])
    );
    assert!(answer.report.iter().all(|l| !l.contains("secret-sentinel")));
    assert!(answer.needs.is_empty());
    assert_eq!(
        answer,
        Migrated::new(json!({}), answer.report.clone(), Vec::new())
    );
    // Repeating on the migrated bag changes nothing.
    assert_eq!(
        MemoryMigration::migrate(json!({}), "1.5.5"),
        Migrated::unchanged(json!({}))
    );
}

#[test]
fn a_current_bag_echoes_byte_identical() {
    for settings in [
        json!({"token": "x"}),
        json!({"input_budget_bytes": 4096}),
        json!({"other": 1, "token": null}),
        json!({}),
    ] {
        assert_eq!(
            MemoryMigration::migrate(settings.clone(), "1.6.0"),
            Migrated::unchanged(settings)
        );
    }
}
