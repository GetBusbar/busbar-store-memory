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
/// saturates: it bounds nothing a request can reach. Negative numbers and fractions answer `None`, zero 0.
/// The tree keeps each number's lexeme, and the lexeme is read exactly, never through binary64: a fraction
/// near a whole number (`9007199254740992.5`) is a fraction, and a whole number past `f64` (`1e400`) saturates.
fn whole(value: &Value) -> Option<usize> {
    match value.as_raw_number() {
        Some(raw) => whole_lexeme(raw.as_str().as_bytes()),
        // A number built in memory, not parsed, has no lexeme: only an exact unsigned integer is whole.
        None => value
            .as_u64()
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
    }
}

/// Splits `text` after its leading ASCII digits.
fn split_digits(text: &[u8]) -> (&[u8], &[u8]) {
    let end = text
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(text.len());
    text.split_at(end)
}

/// The whole number an RFC 8259 number lexeme names, exactly: `None` for a malformed lexeme, a negative
/// number or a fraction; 0 for any spelling of zero; `usize::MAX` for a whole number past it.
fn whole_lexeme(text: &[u8]) -> Option<usize> {
    let (negative, rest) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, text),
    };
    let (int, rest) = split_digits(rest);
    // `int = zero / ( digit1-9 *DIGIT )`: no leading zero.
    if int.is_empty() || (int.len() > 1 && int.first() == Some(&b'0')) {
        return None;
    }
    let (frac, rest) = match rest.split_first() {
        Some((b'.', after)) => match split_digits(after) {
            (frac, rest) if !frac.is_empty() => (frac, rest),
            _ => return None,
        },
        _ => (&[][..], rest),
    };
    let (exponent, rest) = match rest.split_first() {
        Some((b'e' | b'E', after)) => {
            let (minus, after) = match after.split_first() {
                Some((b'-', after)) => (true, after),
                Some((b'+', after)) => (false, after),
                _ => (false, after),
            };
            let (digits, rest) = split_digits(after);
            if digits.is_empty() {
                return None;
            }
            // Saturates far past any digit count a document can hold, so the sign of `scale` stays exact.
            let magnitude = digits.iter().fold(0i64, |acc, d| {
                acc.saturating_mul(10).saturating_add(i64::from(d - b'0'))
            });
            (if minus { -magnitude } else { magnitude }, rest)
        }
        _ => (0, rest),
    };
    if !rest.is_empty() {
        return None;
    }
    // The value is `digits * 10^(exponent - frac.len())`, `digits` being `int` then `frac`.
    let digits = || int.iter().chain(frac).map(|d| d - b'0');
    let total = int.len().saturating_add(frac.len());
    let leading = digits().take_while(|d| *d == 0).count();
    if leading == total {
        return Some(0);
    }
    if negative {
        return None;
    }
    // Trailing zeros move into the exponent; what is left ends in a non-zero digit, so a negative scale is a
    // fraction.
    let trailing = digits().rev().take_while(|d| *d == 0).count();
    let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let scale = exponent
        .saturating_sub(count(frac.len()))
        .saturating_add(count(trailing));
    if scale < 0 {
        return None;
    }
    let significant = total - leading - trailing;
    // u64::MAX has 20 digits: a whole number with more is past it (and past usize::MAX).
    if count(significant).saturating_add(scale) > 20 {
        return Some(usize::MAX);
    }
    let exact = digits()
        .skip(leading)
        .take(significant)
        .try_fold(0u64, |n, d| n.checked_mul(10)?.checked_add(u64::from(d)))
        .and_then(|n| {
            u32::try_from(scale)
                .ok()
                .and_then(|s| 10u64.checked_pow(s))
                .and_then(|power| n.checked_mul(power))
        });
    Some(
        exact
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX),
    )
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
            members.remove(&key);
        }
    }
    // u1 (designer 1, STORE-ATOMIC-POINTS): a bag carrying a key 1.6 drops is a 1.5.x bag. Its budget under
    // `max_out` is dropped with its line, so an upgraded config always opens; a current bag keeps what it says and
    // `budget_floor` refuses it.
    let max_out = crate::engine::OUT_MAX;
    if !removed.is_empty() && budget < max_out {
        if let Some(members) = object.as_object_mut() {
            members.remove(&BUDGET_KEY);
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
