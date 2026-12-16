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
    let settled = settle(
        br#"{"token":"x","input_budget_bytes":33554432,"other":{"nested":"secret-sentinel"}}"#,
    )
    .expect("converts");
    assert_eq!(settled.budget, 33554432);
    assert_eq!(
        canonical(&settled),
        serde_json::json!({"input_budget_bytes": 33554432})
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
fn a_malformed_bag_never_echoes_a_token_value_in_its_refusal() {
    for bag in [
        &br#"{"token":"s3cr3t-sentinel",}"#[..],
        br#"{"token":"s3cr3t-sentinel" "x":1}"#,
        br#"{"token":"s3cr3t-sentinel"}}"#,
        br#"{"token":s3cr3t-sentinel}"#,
        br#"{"token":"s3cr3t\q-sentinel"}"#,
        br#"{"token":"s3cr3t-sentinel"#,
        b"{\"token\":\"s3cr3t-sentinel\",\n}",
    ] {
        let fail = settle(bag).expect_err("malformed JSON is refused");
        assert_eq!(
            fail.code(),
            refused::R_CONFIG,
            "{}",
            String::from_utf8_lossy(bag)
        );
        let text = fail.text();
        assert!(text.contains("invalid memory plugin config"), "{text}");
        for fragment in ["s3cr3t", "cr3t", "sentinel", "\"token\""] {
            assert!(
                !text.contains(fragment),
                "refusal echoes input {fragment:?}: {text}"
            );
        }
    }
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

/// Issue #6: a fraction is a fraction however close to a whole number binary64 would round it.
#[test]
fn a_fraction_next_to_a_whole_number_is_refused_not_rounded() {
    for number in [
        "9007199254740992.5",
        "16777216.00000000000000001",
        "16777215.99999999999999999",
        "18446744073709551616.5",
        "1.000000000000000000001e20",
        "33554432.000000000000000000000000001e0",
    ] {
        let bag = format!(r#"{{"input_budget_bytes":{number}}}"#);
        let fail = settle(bag.as_bytes()).expect_err("a fraction is not a budget");
        assert_eq!(fail.code(), refused::R_CONFIG, "{number}");
        assert!(
            fail.text()
                .contains("input_budget_bytes must be a positive integer"),
            "{number}: {}",
            fail.text()
        );
    }
}

/// Issue #6: a whole number is read exactly, past 2^53 too, and one past `f64` saturates like one past usize.
#[test]
fn a_whole_number_budget_is_exact_and_one_past_f64_saturates() {
    let exact = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    for (number, budget) in [
        ("123456789012345678e1", exact(1_234_567_890_123_456_780)),
        ("9007199254740993", exact(9_007_199_254_740_993)),
        ("9007199254740993.000", exact(9_007_199_254_740_993)),
        ("18446744073709551615", exact(u64::MAX)),
        ("1e400", usize::MAX),
        ("1E500", usize::MAX),
        ("1.5e400", usize::MAX),
        ("1e99999999999999999999999999", usize::MAX),
    ] {
        let bag = format!(r#"{{"input_budget_bytes":{number}}}"#);
        let settled = settle(bag.as_bytes()).expect("a whole number is a budget");
        assert_eq!(settled.budget, budget, "{number}");
        assert_eq!(settled.canonical, None, "{number}");
        assert!(budget_floor(settled.budget).is_ok(), "{number}");
        let (parsed, _) = parse(bag.as_bytes()).expect("parses");
        assert_eq!(parsed, budget, "{number}");
    }
    // A 1.5.x bag keeps such a budget, lexeme verbatim, and the canonical bag is a fixed point.
    let settled = settle(br#"{"token":"x","input_budget_bytes":1e400}"#).expect("converts");
    assert_eq!(settled.budget, usize::MAX);
    assert_eq!(
        settled.canonical.as_deref(),
        Some(&br#"{"input_budget_bytes":1e400}"#[..])
    );
    let again = settle(settled.canonical.as_deref().expect("converted")).expect("accepted");
    assert_eq!(again.canonical, None);
    assert_eq!(again.budget, usize::MAX);
}

/// Every spelling of the schema's integer: fraction and exponent cancel exactly; zero, negatives and real
/// fractions are refused.
#[test]
fn every_spelling_of_a_whole_number_is_read_exactly() {
    for (number, budget) in [
        ("1", 1),
        ("0.5e1", 5),
        ("100e-2", 1),
        ("1.25e2", 125),
        ("12.50e1", 125),
        ("1E+3", 1000),
        ("1e-0", 1),
        ("4096.000", 4096),
        ("0.016777216e9", 16_777_216),
        ("167772160000e-4", 16_777_216),
    ] {
        let bag = format!(r#"{{"input_budget_bytes":{number}}}"#);
        let settled = settle(bag.as_bytes()).expect("a whole number is a budget");
        assert_eq!(settled.budget, budget, "{number}");
    }
    for number in [
        "0", "-0", "0.0", "-0.0", "0e5", "0e-400", "-1", "-1e400", "-1.0", "1.25e1", "1000e-4",
        "1e-1", "1e-400", "0.1",
    ] {
        let bag = format!(r#"{{"input_budget_bytes":{number}}}"#);
        let fail = settle(bag.as_bytes()).expect_err("not a positive whole number");
        assert_eq!(fail.code(), refused::R_CONFIG, "{number}");
    }
}

/// The lexeme reader follows RFC 8259's grammar itself, so it never trusts a lexeme the parser let through.
#[test]
fn the_lexeme_reader_refuses_what_rfc_8259_refuses() {
    for lexeme in [
        "", "-", "+1", "01", "-01", "1.", ".5", "1e", "1e+", "1.e3", "1x", "1 ", "0x10", "1e3.0",
        "--1",
    ] {
        assert_eq!(whole_lexeme(lexeme.as_bytes()), None, "{lexeme:?}");
    }
    assert_eq!(whole_lexeme(b"0"), Some(0));
    assert_eq!(whole_lexeme(b"18446744073709551616"), Some(usize::MAX));
    let exact = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    assert_eq!(
        whole_lexeme(b"1e19"),
        Some(exact(10_000_000_000_000_000_000))
    );
    assert_eq!(whole_lexeme(b"1e20"), Some(usize::MAX));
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

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an input budget below the store's declared `max_out` (the one commit
/// bound core sizes a commit by, 16 MiB), R_CONFIG naming both numbers. `max_out` itself opens, and so does the
/// default: no `input_budget_bytes` is no budget (`usize::MAX`), a 1.5.x bag settles to no budget too.
#[test]
fn a_budget_below_max_out_is_refused_naming_both_numbers_and_the_defaults_open() {
    let max_out = crate::engine::OUT_MAX;
    assert_eq!(max_out, 16 << 20, "the declared max_out");
    let below = budget_floor(max_out - 1);
    assert!(below.is_err(), "a budget one byte under max_out is refused");
    let fail = below.expect_err("asserted above");
    assert_eq!(fail.code(), busbar_plugin_sdk::fail::refused::R_CONFIG);
    assert_eq!(
        fail.text(),
        "input_budget_bytes 16777215 is below this store's max_out 16777216: core sizes one commit up to \
         max_out, so a smaller input budget would refuse it; set input_budget_bytes to at least 16777216 or omit it"
    );
    assert!(budget_floor(max_out).is_ok(), "a budget of max_out opens");
    for bag in [&b""[..], b"null", b"{}", br#"{"token":"x"}"#] {
        let settled = settle(bag).expect("accepted");
        assert!(
            budget_floor(settled.budget).is_ok(),
            "the default budget opens: {}",
            String::from_utf8_lossy(bag)
        );
    }
}

/// u1 (designer 1, STORE-ATOMIC-POINTS 21:44): a 1.5.x bag's budget under `max_out` is dropped at settle with its log
/// line, so an upgraded config always opens. A bag carrying a key 1.6 drops is a 1.5.x bag; its budget at or above
/// `max_out` stays (above), one under it goes with one line naming the key and both numbers, and the bag settles to
/// no budget, which the floor opens. A current bag's budget under `max_out` is not dropped: `open` refuses it (B1).
#[test]
fn a_1_5_x_bags_budget_under_max_out_is_dropped_with_its_line_and_the_bag_opens() {
    let settled = settle(br#"{"token":"x","input_budget_bytes":4096}"#).expect("converts");
    assert_eq!(
        settled.budget,
        usize::MAX,
        "the 1.5.x bag's budget under max_out is dropped"
    );
    assert_eq!(canonical(&settled), serde_json::json!({}));
    let mut lines = settled.removed.clone();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            "removed settings.input_budget_bytes: 4096 is below this store's max_out 16777216, so the upgraded \
             bag keeps no input budget"
                .to_owned(),
            line("token"),
        ]
    );
    assert!(
        budget_floor(settled.budget).is_ok(),
        "the upgraded bag opens"
    );
    let again = settle(settled.canonical.as_deref().expect("converted")).expect("accepted");
    assert_eq!(again.canonical, None, "the settled bag is a fixed point");
    // One byte under max_out goes too; max_out itself stays.
    let under = settle(br#"{"token":"x","input_budget_bytes":16777215}"#).expect("converts");
    assert_eq!(under.budget, usize::MAX);
    let at = settle(br#"{"token":"x","input_budget_bytes":16777216}"#).expect("converts");
    assert_eq!(at.budget, 16777216);
    // A current bag keeps what it says, and open's floor refuses it.
    let current = settle(br#"{"input_budget_bytes":4096}"#).expect("accepted");
    assert_eq!(current.budget, 4096);
    assert!(budget_floor(current.budget).is_err());
}

/// Golden: the canonical bag's exact bytes (number lexemes verbatim, dropped keys gone). Must pass before and
/// after the JSON stack swap.
#[test]
fn the_canonical_bag_bytes_are_pinned() {
    for (bag, want) in [
        (
            &br#"{"zz":0,"input_budget_bytes":1e12}"#[..],
            &br#"{"input_budget_bytes":1e12}"#[..],
        ),
        (
            br#"{"token":"x","input_budget_bytes":18446744073709551617}"#,
            br#"{"input_budget_bytes":18446744073709551617}"#,
        ),
        (
            br#"{"input_budget_bytes":4194304000.0,"b":[1,2],"a":{}}"#,
            br#"{"input_budget_bytes":4194304000.0}"#,
        ),
    ] {
        let settled = settle(bag).expect("converts");
        assert_eq!(
            settled.canonical.as_deref(),
            Some(want),
            "{}",
            String::from_utf8_lossy(bag)
        );
    }
    let settled = settle(br#"{"x":1}"#).expect("converts");
    assert_eq!(settled.canonical.as_deref(), Some(&b"{}"[..]));
}

/// JSON-STANDARD: the plugin's JSON is `busbar_plugin_sdk::json`; serde_json is a test oracle only.
#[test]
fn serde_json_is_not_a_normal_dependency() {
    let manifest = include_str!("../../Cargo.toml");
    let normal = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .expect("a [dependencies] table");
    assert!(
        !normal.contains("serde_json"),
        "serde_json is in [dependencies]; use busbar_plugin_sdk::json"
    );
}
