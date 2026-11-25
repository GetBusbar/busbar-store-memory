// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The memory store over the IF §14 conformance suites (`busbar-plugin-test`): the store suite runs the generic
//! cases and the kind's contract cases (C-STORE-COMMIT, STORE-TRANSACTIONS §8 item 18; C-STORE-INFO, which
//! requires `info` to answer DUR_EPHEMERAL exactly because `FB_EPHEMERAL` is declared; C-ALIAS for the
//! `memory` word) against this plugin's own static (linked) and, when CI sets `BUSBAR_PLUGIN_CDYLIB` to the
//! release cdylib it built in its own step, that image through admit. `suites::migrate` holds the round-31
//! shape: a 1.5.5 bag converts on `open` and states its canonical form back, the canonical form is a fixed
//! point, and a bad bag is refused as config.

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::store::{OpenError, StoreCase, StoreHarness};
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_memory_plugin::PLUGIN;

#[test]
fn the_store_suite_holds_for_this_plugin() {
    suites::store(&PLUGIN, b"{}", FakeNeeds::new());
}

/// The budget is above the commit bound the store declares (`max_out`, 16 MiB: INTERFACE-MOVE row 12b, S5 (a)):
/// core sizes a commit up to that bound, and the suite's M17 `atomic` case commits a candidate that fills it, so a
/// budget under it would refuse a commit core is entitled to send.
#[test]
fn the_store_suite_holds_with_an_input_budget() {
    suites::store(
        &PLUGIN,
        br#"{"input_budget_bytes":33554432}"#,
        FakeNeeds::new(),
    );
}

#[test]
fn an_empty_bag_is_canonical_and_a_fixed_point() {
    suites::migrate(
        &PLUGIN,
        b"{}",
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_1_5_5_token_bag_settles_to_the_empty_bag() {
    suites::migrate(
        &PLUGIN,
        br#"{"token":"x"}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(b"{}"),
            core_cfg: &[],
        },
    );
}

#[test]
fn every_1_5_5_key_is_dropped_and_the_budget_is_kept() {
    suites::migrate(
        &PLUGIN,
        br#"{"token":"x","other":{"n":1},"input_budget_bytes":33554432}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(br#"{"input_budget_bytes":33554432}"#),
            core_cfg: &[],
        },
    );
}

#[test]
fn a_bad_budget_is_refused_as_config() {
    suites::migrate(
        &PLUGIN,
        br#"{"input_budget_bytes":0}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an instance input budget below the store's declared `max_out`
/// (16 MiB, the one commit bound core sizes a commit by), REFUSED R_CONFIG naming both numbers.
#[test]
fn open_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let case = StoreCase::new("floor", br#"{"input_budget_bytes":16777215}"#.to_vec());
    let text = match host.open(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "open refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
}

/// k1 (designer 1, STORE-ATOMIC-POINTS 21:44): `check` calls the same `budget_floor` `open` does, so `--validate`
/// refuses the budget `open` refuses, REFUSED R_CONFIG naming both numbers.
#[test]
fn check_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let case = StoreCase::new("floor", br#"{"input_budget_bytes":16777215}"#.to_vec());
    let text = match host.check(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "check refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
    let at = StoreCase::new("floor", br#"{"input_budget_bytes":16777216}"#.to_vec());
    assert!(host.check(&at).is_ok(), "check accepts a budget of max_out");
}

/// u1 (designer 1, STORE-ATOMIC-POINTS 21:44): a 1.5.x bag's budget under `max_out` is dropped at settle with its log
/// line, so the upgraded config opens and states the bag back without it.
#[test]
fn a_1_5_5_bags_budget_under_max_out_is_dropped_and_the_bag_opens() {
    suites::migrate(
        &PLUGIN,
        br#"{"token":"x","input_budget_bytes":4096}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(b"{}"),
            core_cfg: &[],
        },
    );
}
