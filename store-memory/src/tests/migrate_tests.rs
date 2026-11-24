// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn line(key: &str) -> String {
    format!("removed settings.{key}: the memory store never used this setting")
}

fn canonical(settled: &Settled) -> serde_json::Value {
    serde_json::from_slice(settled.canonical.as_ref().expect("a converted bag")).expect("JSON")
}

#[test]
fn a_1_5_5_token_is_dropped_without_resolving_or_disclosing_its_value() {
    for token in [
        r#""private-token-sentinel""#,
        r#"{"env":"UNAVAILABLE_MEMORY_TOKEN_SENTINEL"}"#,
        "null",
        r#"["arbitrary-old-value"]"#,
    ] {
        let bag = format!(r#"{{"token":{token}}}"#);
        let settled = settle(bag.as_bytes()).expect("a 1.5.5 bag converts");
        assert_eq!(canonical(&settled), serde_json::json!({}));
        assert_eq!(settled.removed, vec![line("token")]);
        assert_eq!(settled.budget, usize::MAX);
        assert!(settled.removed.iter().all(|l| !l.contains("sentinel")));
    }
}

#[test]
fn every_1_5_5_key_goes_with_one_report_line_each_and_the_budget_stays() {
    // 1.5.5 never read the bag, so every key but the one 1.6 reads is dropped, not only `token`.
    let settled =
        settle(br#"{"token":"x","input_budget_bytes":4096,"other":{"nested":"secret-sentinel"}}"#)
            .expect("converts");
    assert_eq!(settled.budget, 4096);
    assert_eq!(
        canonical(&settled),
        serde_json::json!({"input_budget_bytes": 4096})
    );
    let mut lines = settled.removed.clone();
    lines.sort();
    assert_eq!(lines, vec![line("other"), line("token")]);
    assert!(lines.iter().all(|l| !l.contains("secret-sentinel")));
}

#[test]
fn a_canonical_bag_answers_nothing_so_the_converted_one_is_a_fixed_point() {
    for bag in [
        &b""[..],
        b"  \n",
        b"null",
        b"{}",
        br#"{"input_budget_bytes":4096}"#,
    ] {
        let settled = settle(bag).expect("accepted");
        assert_eq!(settled.canonical, None, "{}", String::from_utf8_lossy(bag));
        assert!(settled.removed.is_empty());
    }
    let converted = settle(br#"{"token":"x"}"#).expect("converts");
    let again = settle(converted.canonical.as_deref().expect("converted")).expect("accepted");
    assert_eq!(
        again.canonical, None,
        "opening the settled bag changes nothing"
    );
}

#[test]
fn a_bad_bag_is_refused_as_config_naming_what_was_wrong() {
    for (bag, reason) in [
        (&b"{"[..], "invalid memory plugin config"),
        (b"true", "got a boolean"),
        (b"7", "got a number"),
        (b"\"x\"", "got a string"),
        (b"[1]", "got an array"),
        (
            br#"{"input_budget_bytes":0}"#,
            "input_budget_bytes must be a positive integer",
        ),
        (
            br#"{"input_budget_bytes":-1}"#,
            "input_budget_bytes must be a positive integer",
        ),
        (
            br#"{"input_budget_bytes":"1"}"#,
            "input_budget_bytes must be a positive integer",
        ),
        (
            br#"{"input_budget_bytes":1.5}"#,
            "input_budget_bytes must be a positive integer",
        ),
        (
            br#"{"input_budget_bytes":-1.0}"#,
            "input_budget_bytes must be a positive integer",
        ),
        (
            br#"{"input_budget_bytes":null}"#,
            "input_budget_bytes must be a positive integer",
        ),
    ] {
        let fail = settle(bag).expect_err("refused");
        assert_eq!(
            fail.code(),
            refused::R_CONFIG,
            "{}",
            String::from_utf8_lossy(bag)
        );
        assert!(fail.text().contains(reason), "{}: {}", reason, fail.text());
    }
}

#[test]
fn a_whole_number_budget_in_any_json_spelling_is_the_schemas_integer() {
    // The schema's `integer` admits a whole number written with a fraction or an exponent, so open does too.
    for (bag, budget) in [
        (&br#"{"input_budget_bytes":4096.0}"#[..], 4096),
        (br#"{"input_budget_bytes":1e3}"#, 1000),
        // Past the address space a budget bounds nothing a request can reach: it saturates.
        (
            br#"{"input_budget_bytes":18446744073709551616}"#,
            usize::MAX,
        ),
    ] {
        let settled = settle(bag).expect("a whole number is a budget");
        assert_eq!(settled.budget, budget, "{}", String::from_utf8_lossy(bag));
    }
}

#[test]
fn a_dropped_key_is_named_escaped_so_it_cannot_forge_a_log_line() {
    let settled = settle(b"{\"a\\nWARN forged\\u001b[31m\":1}").expect("converts");
    assert_eq!(settled.removed.len(), 1);
    let reported = &settled.removed[0];
    assert!(
        !reported.contains('\n') && !reported.contains('\u{1b}'),
        "the key is escaped: {reported}"
    );
    assert!(reported.contains("a\\nWARN forged"), "{reported}");
}
