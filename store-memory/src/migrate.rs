// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THIS PLUGIN'S MIGRATION (ABI-MIN3-INTERFACE §7.2 round 31, MIGRATE-ON-BOOT P5), called from `open` and `check`
//! on every load path. The memory store is ephemeral: it has no data, so no marker to read and nothing newer
//! than itself to refuse. Its migration is the settings bag rule: 1.5.5 never read the bag, so every key a 1.5.x
//! config carries (`token` and any other) is dropped, with one report line each naming the key and never its
//! value; the only setting 1.6 reads is `input_budget_bytes`. A bag that already is canonical answers nothing
//! (`Settled::canonical` is `None`), so a second `open` of the returned CONFIG is a fixed point.

use busbar_plugin_abi::fail::{refused, Fail};
use serde_json::{Map, Value};

/// The only setting this store reads.
const BUDGET_KEY: &str = "input_budget_bytes";

/// What `open` learned from the bag.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Settled {
    /// The most request bytes one entry accepts; `usize::MAX` = host admission only.
    pub(crate) budget: usize,
    /// The canonical bag, when the bag held anything the store drops; `None` = the bag was canonical.
    pub(crate) canonical: Option<Vec<u8>>,
    /// One line per dropped key (its name, never its value).
    pub(crate) removed: Vec<String>,
}

fn config(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        _ => "an array",
    }
}

/// Reads the bag: blank, `null` and `{}` are the defaults; an object keeps `input_budget_bytes` (a positive
/// integer) and drops every other key; anything else is refused naming what was wrong.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a value that is not an object, or an `input_budget_bytes` that is not a
/// positive integer.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let mut settled = Settled {
        budget: usize::MAX,
        canonical: None,
        removed: Vec::new(),
    };
    if bytes.trim_ascii().is_empty() {
        return Ok(settled);
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| config(format!("invalid memory plugin config: {e}")))?;
    let mut object = match value {
        Value::Null => return Ok(settled),
        Value::Object(object) => object,
        other => {
            return Err(config(format!(
                "invalid memory plugin config: expected a JSON object, got {}",
                kind_of(&other)
            )));
        }
    };
    let budget = object.remove(BUDGET_KEY);
    if let Some(budget) = &budget {
        settled.budget = budget
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| config(format!("{BUDGET_KEY} must be a positive integer")))?;
    }
    if object.is_empty() {
        return Ok(settled);
    }
    // Every key left is one the store drops: a line each, and the canonical bag stated back.
    settled.removed = object
        .keys()
        .map(|key| {
            format!(
                "removed settings.{}: the memory store never used this setting",
                key.escape_debug()
            )
        })
        .collect();
    let kept: Map<String, Value> = budget
        .into_iter()
        .map(|budget| (BUDGET_KEY.to_owned(), budget))
        .collect();
    settled.canonical = Some(
        serde_json::to_vec(&kept)
            .map_err(|e| config(format!("invalid memory plugin config: {e}")))?,
    );
    Ok(settled)
}

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
