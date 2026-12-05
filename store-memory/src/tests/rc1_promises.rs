// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PROM-7f4a2e568fc78185: the memory store "keeps virtual keys, budgets, rate limits, and usage counters in process
//! RAM". The store is neutral: core names each kind of record by its own namespace, so the four kinds below are four
//! namespaces. Each is written, read back, and updated through the store, and none of it outlives the instance.

use super::*;

const KEYS_NS: [u8; 16] = [0x11; 16];
const BUDGETS_NS: [u8; 16] = [0x12; 16];
const RATE_LIMITS_NS: [u8; 16] = [0x13; 16];
const USAGE_NS: [u8; 16] = [0x14; 16];

fn read_one(e: &Engine, ns: [u8; 16], key: &[u8]) -> Option<Vec<u8>> {
    read_at(e, ns, &[key], unguarded(), 100)
        .expect("unguarded")
        .remove(0)
}

fn write_all_four(e: &Engine) {
    let c = candidate(
        1,
        1,
        vec![
            Mutation::Put(KEYS_NS, b"vk-1".to_vec(), b"virtual key record".to_vec()),
            Mutation::Put(BUDGETS_NS, b"vk-1".to_vec(), b"budget 500".to_vec()),
            Mutation::Put(RATE_LIMITS_NS, b"vk-1".to_vec(), b"60 per minute".to_vec()),
            Mutation::Put(USAGE_NS, b"vk-1".to_vec(), 7u64.to_be_bytes().to_vec()),
        ],
    );
    assert_eq!(code(e, &c, 100), wire::COMMIT_APPLIED);
}

#[test]
fn promise_memory_holds_keys_budgets_rate_limits_and_usage_counters__all_four_kinds_are_held_and_read_back(
) {
    let e = engine();
    write_all_four(&e);
    assert_eq!(
        read_one(&e, KEYS_NS, b"vk-1"),
        Some(b"virtual key record".to_vec())
    );
    assert_eq!(
        read_one(&e, BUDGETS_NS, b"vk-1"),
        Some(b"budget 500".to_vec())
    );
    assert_eq!(
        read_one(&e, RATE_LIMITS_NS, b"vk-1"),
        Some(b"60 per minute".to_vec())
    );
    assert_eq!(
        read_one(&e, USAGE_NS, b"vk-1"),
        Some(7u64.to_be_bytes().to_vec())
    );
}

#[test]
fn promise_memory_holds_keys_budgets_rate_limits_and_usage_counters__a_counter_advances_in_place_and_the_other_kinds_stay(
) {
    let e = engine();
    write_all_four(&e);
    let mut bump = candidate(
        2,
        2,
        vec![Mutation::Put(
            USAGE_NS,
            b"vk-1".to_vec(),
            8u64.to_be_bytes().to_vec(),
        )],
    );
    bump.predicates = vec![(
        USAGE_NS,
        b"vk-1".to_vec(),
        Some(7u64.to_be_bytes().to_vec()),
    )];
    assert_eq!(code(&e, &bump, 101), wire::COMMIT_APPLIED);
    assert_eq!(
        read_one(&e, USAGE_NS, b"vk-1"),
        Some(8u64.to_be_bytes().to_vec())
    );
    assert_eq!(
        read_one(&e, KEYS_NS, b"vk-1"),
        Some(b"virtual key record".to_vec())
    );
    assert_eq!(
        read_one(&e, BUDGETS_NS, b"vk-1"),
        Some(b"budget 500".to_vec())
    );
    assert_eq!(
        read_one(&e, RATE_LIMITS_NS, b"vk-1"),
        Some(b"60 per minute".to_vec())
    );
}

#[test]
fn promise_memory_holds_keys_budgets_rate_limits_and_usage_counters__in_ram_only_a_new_instance_holds_none_of_it(
) {
    let first = engine();
    write_all_four(&first);
    assert_eq!(
        first.info_rec().durability,
        wire::DUR_EPHEMERAL,
        "the store states that what it holds is lost with the process"
    );
    // A new instance of the same dataset id (what a restart opens) finds nothing of the first one's records.
    let second = engine();
    assert_eq!(second.info_rec().durability, wire::DUR_EPHEMERAL);
    for ns in [KEYS_NS, BUDGETS_NS, RATE_LIMITS_NS, USAGE_NS] {
        assert_eq!(read_one(&second, ns, b"vk-1"), None);
    }
}
