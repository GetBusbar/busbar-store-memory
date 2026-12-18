// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Nothing is kept per commit, and a commit costs the same on a store that has served many as on a new one.
//! An earlier revision kept a receipt per commit and re-read every receipt on every commit; an engine that
//! flushed one journal record per request slowed with each request until it stopped serving. These cases hold
//! the store to the opposite: the state after 20,000 commits is the state after 10, and so is the cost.

use super::*;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
use std::time::{Duration, Instant};

const DATASET: [u8; 16] = [1; 16];
const WRITER: [u8; 16] = [2; 16];
const NS: [u8; 16] = [3; 16];
/// The slots the writer cycles through, as a journal's flusher does.
const SLOTS: u64 = 4;

fn key(i: u64) -> [u8; 9] {
    let mut key = [b'R'; 9];
    key[1..].copy_from_slice(&i.to_be_bytes());
    key
}

/// Commit `i` of a rolling window: put record `i`, delete record `i - 1`.
fn rolling(i: u64) -> Reply {
    request(i, true)
}

/// Commit `i`: put record `i` when `put`, then delete record `i - 1`.
fn request(i: u64, put: bool) -> Reply {
    mutations(i, put.then_some(i), Some(i - 1))
}

/// Commit `i` (its slot and seq): put record `put`, then delete record `delete`, each when named.
fn mutations(i: u64, put: Option<u64>, delete: Option<u64>) -> Reply {
    let mut request = Reply::new();
    request
        .put_pod(
            wire::tag::CAND_HEAD,
            &wire::CandHead {
                id: wire::AttemptId {
                    dataset: DATASET,
                    writer: WRITER,
                    operation: [5; 16],
                    writer_epoch: 1,
                    execution_epoch: 1,
                },
                codec: wire::CODEC_VERSION,
                slot: (i % SLOTS) as u32,
                seq: i,
                guard: wire::TimeGuard {
                    flags: 0,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
            },
        )
        .unwrap();
    let mutation = |tag, key_len| wire::MutationRec {
        namespace: NS,
        tag,
        key_len,
        exact_length: 0,
    };
    if let Some(put) = put {
        let mut record = key(put).to_vec();
        record.extend_from_slice(&[0xA5; 256]);
        request
            .put_pod_tail(
                wire::tag::MUTATION,
                &mutation(wire::MUTATION_PUT, 9),
                &record,
            )
            .unwrap();
    }
    if let Some(delete) = delete {
        request
            .put_pod_tail(
                wire::tag::MUTATION,
                &mutation(wire::MUTATION_DELETE, 9),
                &key(delete),
            )
            .unwrap();
    }
    request.put(wire::tag::RESULT, b"result").unwrap();
    request
}

fn apply(engine: &Engine, i: u64) -> Duration {
    let request = rolling(i);
    let started = Instant::now();
    let done = engine
        .commit_req(request.as_bytes(), [i as u8; 32], || i)
        .unwrap();
    let took = started.elapsed();
    assert_eq!(done.code, wire::COMMIT_APPLIED);
    took
}

/// Everything the store holds: namespaces, records, slot-row places.
fn held_things(engine: &Engine) -> (usize, usize, usize) {
    let state = engine.guard().unwrap();
    (
        state.records.len(),
        state.records.values().map(HashMap::len).sum(),
        state.slots.values().map(Vec::len).sum(),
    )
}

#[test]
fn the_store_holds_after_many_commits_what_it_holds_after_a_few() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    for i in 1..=10 {
        apply(&engine, i);
    }
    let early = held_things(&engine);
    // The records namespace and the generation namespace; one live record and one generation record; one
    // row place per slot the writer used.
    assert_eq!(early, (2, 2, SLOTS as usize));
    for i in 11..=20_000 {
        apply(&engine, i);
    }
    assert_eq!(held_things(&engine), early, "nothing is kept per commit");
    let state = engine.guard().unwrap();
    assert_eq!(state.generation(NS).unwrap(), 20_000);
    assert!(state.get(NS, &key(20_000)).is_some());
    assert!(state.get(NS, &key(19_999)).is_none());
}

#[test]
fn a_commit_costs_the_same_after_many_commits() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    // The fastest commit of a thousand is free of scheduling noise, and a cost that grew with the commits
    // already served would raise it (the receipt sweep was forty times slower by commit 110,000).
    let fastest = |range: std::ops::RangeInclusive<u64>| {
        range
            .map(|i| apply(&engine, i))
            .min()
            .unwrap_or(Duration::MAX)
    };
    fastest(1..=200);
    let early = fastest(201..=1_200);
    fastest(1_201..=19_000);
    let late = fastest(19_001..=20_000);
    assert!(
        late <= early * 8,
        "the fastest commit after 19,000 took {late:?}, against {early:?} at the start"
    );
}

#[test]
fn a_namespace_its_deletes_empty_is_dropped_with_its_table() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    apply(&engine, 1);
    // Commit 2 only deletes record 1, the namespace's last record.
    let done = engine
        .commit_req(request(2, false).as_bytes(), [2; 32], || 2)
        .unwrap();
    assert_eq!(done.code, wire::COMMIT_APPLIED);
    let state = engine.guard().unwrap();
    assert!(
        !state.records.contains_key(&NS),
        "an emptied namespace keeps no table, so its peak capacity is released"
    );
    assert!(state.get(NS, &key(1)).is_none());
    assert_eq!(
        state.generation(NS).unwrap(),
        2,
        "the delete still advanced it"
    );
}

/// RED (codeaudit round 1, store-memory LOW): a PUT that replaces a key its table already holds adds no entry,
/// so it reserves no room: overwriting a record of a full table neither grows nor rehashes it.
#[test]
fn an_overwrite_of_a_full_table_keeps_its_capacity() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    let commit = |i: u64, put: u64| {
        let done = engine
            .commit_req(
                mutations(i, Some(put), None).as_bytes(),
                [i as u8; 32],
                || i,
            )
            .unwrap();
        assert_eq!(done.code, wire::COMMIT_APPLIED);
    };
    let mut i = 0;
    let full = loop {
        i += 1;
        assert!(i < 100_000, "a table fills to its capacity");
        commit(i, i);
        let state = engine.guard().unwrap();
        let table = &state.records[&NS];
        if table.len() == table.capacity() {
            break table.capacity();
        }
    };
    commit(i + 1, 1);
    let state = engine.guard().unwrap();
    assert_eq!(
        state.records[&NS].len(),
        full,
        "an overwrite adds no record"
    );
    assert_eq!(
        state.records[&NS].capacity(),
        full,
        "an overwrite of a full table reserves no room"
    );
}

/// W-RETAINED (engine PT2 cause F): a table its deletes thin gives its capacity back, not only one they empty.
/// A backlog of `PEAK` records drains to `KEPT`. The namespace never empties, so it keeps its table. Its
/// capacity follows what it holds (at most 8x `KEPT`). It does not stay at the peak's for the life of the
/// process.
#[test]
fn a_table_its_deletes_thin_gives_its_capacity_back() {
    const PEAK: u64 = 4_096;
    const KEPT: u64 = 8;
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    let commit = |i: u64, put: Option<u64>, delete: Option<u64>| {
        let done = engine
            .commit_req(mutations(i, put, delete).as_bytes(), [i as u8; 32], || i)
            .unwrap();
        assert_eq!(done.code, wire::COMMIT_APPLIED);
    };
    for i in 1..=PEAK {
        commit(i, Some(i), None);
    }
    let peak = engine.guard().unwrap().records[&NS].capacity();
    assert!(
        peak >= PEAK as usize,
        "{PEAK} records fit a table of {peak}"
    );
    for i in 1..=(PEAK - KEPT) {
        commit(PEAK + i, None, Some(i));
    }
    let state = engine.guard().unwrap();
    let table = &state.records[&NS];
    assert_eq!(table.len(), KEPT as usize);
    assert!(
        table.capacity() <= 8 * KEPT as usize,
        "a table holding {} records keeps a capacity of {} (its peak was {peak})",
        table.len(),
        table.capacity()
    );
    for kept in (PEAK - KEPT + 1)..=PEAK {
        assert!(state.get(NS, &key(kept)).is_some(), "record {kept} is kept");
    }
}

#[test]
fn scans_reuse_the_key_index_until_a_key_changes() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    let page = |after: Option<&[u8]>| {
        let mut request = Reply::new();
        let flags = if after.is_some() {
            wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION
        } else {
            0
        };
        request
            .put_pod(
                wire::tag::SCAN_HEAD,
                &wire::ScanHead {
                    dataset: DATASET,
                    namespace: NS,
                    flags,
                    generation: 2,
                    max_rows: 1,
                    max_bytes: u64::MAX,
                },
            )
            .unwrap();
        request.put(wire::tag::SCAN_PREFIX, b"").unwrap();
        if let Some(cursor) = after {
            request.put(wire::tag::SCAN_AFTER, cursor).unwrap();
        }
        engine.scan_req(request.as_bytes()).unwrap();
        engine.guard().unwrap().scan_indexes[&NS].keys.as_ptr()
    };
    let commit = |i: u64, put, delete| {
        let done = engine
            .commit_req(mutations(i, put, delete).as_bytes(), [i as u8; 32], || i)
            .unwrap();
        assert_eq!(done.code, wire::COMMIT_APPLIED);
    };
    commit(1, Some(1), None);
    commit(2, Some(2), None);
    let index = page(None);
    assert_eq!(page(Some(&key(1))), index);
    commit(3, Some(1), None);
    assert_eq!(page(None), index, "overwrites preserve key order");
    commit(4, Some(3), None);
    assert!(!engine.guard().unwrap().scan_indexes.contains_key(&NS));
    page(None);
    commit(5, None, Some(1));
    assert!(!engine.guard().unwrap().scan_indexes.contains_key(&NS));
}

#[test]
fn an_exhausted_metadata_scan_counter_refuses_before_recording_a_verdict() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    engine.guard().unwrap().metadata_generation = u64::MAX;
    let fail = engine
        .commit_req(rolling(1).as_bytes(), [1; 32], || 1)
        .unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID);
    let state = engine.guard().unwrap();
    assert_eq!(state.metadata_generation, u64::MAX);
    assert!(state.records.is_empty() && state.slots.is_empty());
}

#[test]
fn an_exhausted_generation_refuses_the_commit_and_changes_nothing() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    apply(&engine, 1);
    {
        let mut state = engine.guard().unwrap();
        let generations = state.records.get_mut(&wire::GENERATION_NS).unwrap();
        let generation = generations.get_mut(NS.as_slice()).unwrap();
        generation.copy_from_slice(&u64::MAX.to_le_bytes());
    }
    let fail = engine
        .commit_req(rolling(2).as_bytes(), [2; 32], || 2)
        .expect_err("the counter cannot advance");
    assert_eq!(fail.code(), refused::R_INVALID);
    let state = engine.guard().unwrap();
    assert_eq!(
        state.generation(NS).unwrap(),
        u64::MAX,
        "never wrapped to 0"
    );
    assert!(state.get(NS, &key(1)).is_some(), "the delete did not apply");
    assert!(state.get(NS, &key(2)).is_none(), "the put did not apply");
    assert!(
        state.slot_row(WRITER, 2).is_none(),
        "no verdict was recorded"
    );
}

#[test]
fn retention_boundary_uses_actual_container_capacity() {
    for below in [false, true] {
        let mut counts: HashMap<[u8; 16], PutCount> = HashMap::default();
        counts.try_reserve(128).unwrap();
        let mut puts: Vec<Staged> = Vec::new();
        puts.try_reserve(128).unwrap();
        let mut first: Vec<(Vec<u8>, Value)> = Vec::new();
        first.try_reserve(128).unwrap();
        let mut tables: Vec<([u8; 16], Table)> = Vec::new();
        tables.try_reserve(128).unwrap();
        let original = (
            counts.capacity(),
            puts.capacity(),
            first.capacity(),
            tables.capacity(),
        );
        let demand = (
            original.0.div_ceil(4) - usize::from(below),
            original.1.div_ceil(4) - usize::from(below),
            original.2.div_ceil(4) - usize::from(below),
            original.3.div_ceil(4) - usize::from(below),
        );
        let mut scratch: Scratch = Scratch::default();
        scratch.keep(counts, puts, first, tables, demand);
        let retained = (
            scratch.put_counts.capacity(),
            scratch.puts.capacity(),
            scratch.first.capacity(),
            scratch.tables.capacity(),
        );
        assert_eq!(retained, if below { (0, 0, 0, 0) } else { original });
    }
    let mut scratch: Scratch = Scratch::default();
    scratch.keep(
        HashMap::<[u8; 16], PutCount>::default(),
        Vec::<Staged>::new(),
        Vec::<(Vec<u8>, Value)>::new(),
        Vec::<([u8; 16], Table)>::new(),
        (0, 0, 0, 0),
    );
    assert_eq!(scratch.put_counts.capacity(), 0);
    assert_eq!(scratch.puts.capacity(), 0);
    assert_eq!(scratch.first.capacity(), 0);
    assert_eq!(scratch.tables.capacity(), 0);
}
