// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::abi::sdk::migrate::{Migrate, Migrated};

/// The version string the door receives for a configuration written by busbar 1.5.5.
const FROM_1_5_5: &str = "1.5.5";

/// One-shot settings conversion, called before any Store instance or secret resolution.
///
/// The bag rule: 1.5.5 never read the memory store's settings bag, so from 1.5.5 every key is
/// dropped with one report line each (the key's name, never its value). A current bag echoes.
/// The memory store is ephemeral, so there is no data step.
pub(crate) struct MemoryMigration;

impl Migrate for MemoryMigration {
    type Kind = busbar_contract::plugin::markers::StoreKind;
    fn migrate(mut settings: serde_json::Value, from: &str) -> Migrated {
        let mut report = Vec::new();
        if from == FROM_1_5_5 {
            if let Some(object) = settings.as_object_mut() {
                report.extend(object.keys().map(|key| {
                    format!("removed settings.{key}: the memory store never used this setting")
                }));
                object.clear();
            }
        }
        let mut answer = Migrated::unchanged(settings);
        answer.report = report;
        answer
    }
}

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
