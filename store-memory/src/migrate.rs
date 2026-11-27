// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THIS PLUGIN'S MIGRATION (ABI-MIN3-INTERFACE §7.2 round 31, MIGRATE-ON-BOOT P5), called from `open` and `check`
//! on every load path. The memory store is ephemeral: it has no data, so no marker to read and nothing newer
//! than itself to refuse. Its migration is the settings bag rule: 1.5.5 never read the bag, so every key a 1.5.x
//! config carries (`token` and any other) is dropped, with one report line each naming the key and never its
//! value; the only setting 1.6 reads is `input_budget_bytes`, and a 1.5.x bag's budget under `max_out` is
//! dropped too, with its line, so an upgraded config always opens (u1). A bag that already is canonical answers nothing
//! (`Settled::canonical` is `None`), so a second `open` of the returned CONFIG is a fixed point.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::json::{self, JsonContainerTrait, JsonValueMutTrait, JsonValueTrait, Value};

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
    if value.is_boolean() {
        "a boolean"
    } else if value.is_number() {
        "a number"
    } else if value.is_str() {
        "a string"
    } else if value.is_array() {
        "an array"
    } else if value.is_object() {
        "an object"
    } else {
        "null"
    }
}

/// The budget a JSON number names, when it is a whole number: the schema's `integer`, which also admits a
/// whole number written with a fraction or an exponent (`4096.0`, `1e3`). A budget past the address space
/// saturates: it bounds nothing a request can reach. Negative numbers and fractions answer `None` or 0.
fn whole(value: &Value) -> Option<usize> {
    let n = match value.as_u64() {
        Some(n) => n,
        // `as` saturates: a negative whole number becomes 0 (refused), one past u64 becomes u64::MAX.
        None => value.as_f64().filter(|f| f.fract() == 0.0)? as u64,
    };
    Some(usize::try_from(n).unwrap_or(usize::MAX))
}

/// Reads the settings object and validates its input budget. Blank input and `null` use the defaults.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a value that is not an object, or an `input_budget_bytes` that is not a
/// positive integer.
pub(crate) fn parse(bytes: &[u8]) -> Result<(usize, Value), Fail> {
    if bytes.trim_ascii().is_empty() {
        return Ok((usize::MAX, json::json!({})));
    }
    let object = json::parse_value(bytes)
        .map_err(|e| config(format!("invalid memory plugin config: {e}")))?;
    if object.is_null() {
        return Ok((usize::MAX, json::json!({})));
    }
    if !object.is_object() {
        return Err(config(format!(
            "invalid memory plugin config: expected a JSON object, got {}",
            kind_of(&object)
        )));
    }
    let budget = match object.get(BUDGET_KEY) {
        Some(value) => whole(value)
            .filter(|n| *n > 0)
            .ok_or_else(|| config(format!("{BUDGET_KEY} must be a positive integer")))?,
        None => usize::MAX,
    };
    Ok((budget, object))
}

/// B1 (STORE-ATOMIC, lane 1A): the store's declared `max_out` is the ONE commit bound core sizes a commit by
/// (row 12b, S5 (a)), so an instance input budget under it would refuse, R_INVALID for ever, a commit core is
/// entitled to send: `open` refuses such a budget, naming both numbers. No budget (`usize::MAX`) is above it.
///
/// # Errors
/// REFUSED R_CONFIG: a budget below `max_out`.
pub(crate) fn budget_floor(budget: usize) -> Result<(), Fail> {
    let max_out = crate::engine::OUT_MAX;
    if budget < max_out {
        return Err(config(format!(
            "{BUDGET_KEY} {budget} is below this store's max_out {max_out}: core sizes one commit up to max_out, \
             so a smaller input budget would refuse it; set {BUDGET_KEY} to at least {max_out} or omit it"
        )));
    }
    Ok(())
}

/// Retains the canonical setting and reports the name of each legacy key removed on open.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let (mut budget, mut object) = parse(bytes)?;
    let mut removed = Vec::new();
    let mut keys: Vec<String> = object
        .as_object()
        .map(|members| members.iter().map(|(key, _)| key.to_string()).collect())
        .unwrap_or_default();
    keys.sort();
    for key in keys {
        if key == BUDGET_KEY {
            continue;
        }
        removed.push(format!(
            "removed settings.{}: the memory store never used this setting",
            key.escape_debug()
        ));
        if let Some(members) = object.as_object_mut() {
            members.remove(key.as_str());
        }
    }
    // u1 (designer 1, STORE-ATOMIC-POINTS): a bag carrying a key 1.6 drops is a 1.5.x bag. Its budget under
    // `max_out` is dropped with its line, so an upgraded config always opens; a current bag keeps what it says and
    // `budget_floor` refuses it.
    let max_out = crate::engine::OUT_MAX;
    if !removed.is_empty() && budget < max_out {
        if let Some(members) = object.as_object_mut() {
            members.remove(BUDGET_KEY);
        }
        removed.push(format!(
            "removed settings.{BUDGET_KEY}: {budget} is below this store's max_out {max_out}, so the upgraded bag \
             keeps no input budget"
        ));
        budget = usize::MAX;
    }
    let canonical = if removed.is_empty() {
        None
    } else {
        Some(
            json::to_vec(&object)
                .map_err(|e| config(format!("invalid memory plugin config: {e}")))?,
        )
    };
    Ok(Settled {
        budget,
        canonical,
        removed,
    })
}

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
