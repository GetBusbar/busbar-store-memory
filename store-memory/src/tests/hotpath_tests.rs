// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A commit's staging (each namespace's PUT count, the values it will keep, the generation record of a
//! namespace mutated for the first time) reuses buffers for steady occupied demand after warmup. Zero demand
//! or a large demand drop releases buffers; increasing demand and failures can require another warmup.

use super::*;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
const DATASET: [u8; 16] = [1; 16];
const WRITER: [u8; 16] = [2; 16];
const NS_A: [u8; 16] = [3; 16];
const NS_B: [u8; 16] = [4; 16];
const NS_C: [u8; 16] = [5; 16];
const NS_D: [u8; 16] = [6; 16];

/// One mutation: namespace, tag, key, value (a PUT's), exact length (a range delete's).
type M<'a> = ([u8; 16], u32, &'a [u8], &'a [u8], u64);

pub(crate) fn put<'a>(ns: [u8; 16], key: &'a [u8], value: &'a [u8]) -> M<'a> {
    (ns, wire::MUTATION_PUT, key, value, 0)
}

pub(crate) fn delete(ns: [u8; 16], key: &[u8]) -> M<'_> {
    (ns, wire::MUTATION_DELETE, key, b"", 0)
}

/// A slotted commit of `mutations` (seq 1 on `slot`), `guard` its time guard flags and bounds.
fn request(slot: u32, guard: (u32, u64, u64), mutations: &[M<'_>]) -> Reply {
    let mut request = Reply::new();
    request
        .put_pod(
            wire::tag::CAND_HEAD,
            &wire::CandHead {
                id: wire::AttemptId {
                    dataset: DATASET,
                    writer: WRITER,
                    operation: [7; 16],
                    writer_epoch: 1,
                    execution_epoch: 1,
                },
                codec: wire::CODEC_VERSION,
                slot,
                seq: 1,
                guard: wire::TimeGuard {
                    flags: guard.0,
                    _r: 0,
                    not_before: guard.1,
                    before: guard.2,
                },
            },
        )
        .unwrap();
    for (namespace, tag, key, value, exact_length) in mutations {
        let mut tail = key.to_vec();
        tail.extend_from_slice(value);
        request
            .put_pod_tail(
                wire::tag::MUTATION,
                &wire::MutationRec {
                    namespace: *namespace,
                    tag: *tag,
                    key_len: key.len() as u32,
                    exact_length: *exact_length,
                },
                &tail,
            )
            .unwrap();
    }
    request.put(wire::tag::RESULT, b"result").unwrap();
    request
}

pub(crate) fn commit(engine: &Engine, slot: u32, mutations: &[M<'_>]) -> u32 {
    let request = request(slot, (0, 0, 0), mutations);
    engine
        .commit_req(request.as_bytes(), [slot as u8; 32], || {
            100 + u64::from(slot)
        })
        .unwrap()
        .code
}

#[test]
fn a_warm_commit_retains_its_staging_capacity() {
    let engine = Engine::new(DATASET, [8; 16], [9; 16], usize::MAX);
    // Warm-up: two namespaces mutated for the first time, two values kept.
    assert_eq!(
        commit(
            &engine,
            0,
            &[put(NS_A, b"k1", b"one"), put(NS_B, b"kb", b"bee")]
        ),
        wire::COMMIT_APPLIED
    );
    // The measured commit: an update, a new record, a delete and a namespace mutated for the first time.
    let warmed = capacities(&engine);
    let code = commit(
        &engine,
        1,
        &[
            put(NS_A, b"k1", b"uno"),
            put(NS_C, b"kc", b"sea"),
            delete(NS_B, b"kb"),
        ],
    );
    assert_eq!(code, wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), warmed);
    // A later commit with another first-time namespace reuses them as well.
    assert_eq!(
        commit(&engine, 2, &[put(NS_D, b"kd", b"dee")]),
        wire::COMMIT_APPLIED
    );
    assert_eq!(capacities(&engine), warmed);
    let state = engine.guard().unwrap();
    assert_eq!(state.get(NS_A, b"k1"), Some(b"uno".as_slice()));
    assert_eq!(state.get(NS_B, b"kb"), None);
    assert_eq!(state.get(NS_C, b"kc"), Some(b"sea".as_slice()));
    assert_eq!(state.get(NS_D, b"kd"), Some(b"dee".as_slice()));
    assert_eq!(state.generation(NS_A).unwrap(), 2);
    assert_eq!(state.generation(NS_B).unwrap(), 2);
    assert_eq!(state.generation(NS_C).unwrap(), 1);
    assert_eq!(state.generation(NS_D).unwrap(), 1);
}

/// Everything the store holds, in key order: each namespace's records and each writer's slot rows.
type Dump = (
    Vec<([u8; 16], Vec<u8>, Vec<u8>)>,
    Vec<([u8; 16], usize, Option<(u64, [u8; 32], u32, u64)>)>,
);

fn dump(engine: &Engine) -> Dump {
    let state = engine.guard().unwrap();
    let mut records: Vec<_> = state
        .records
        .iter()
        .flat_map(|(ns, table)| {
            table
                .iter()
                .map(move |(key, value)| (*ns, key.clone(), value.as_slice().to_vec()))
        })
        .collect();
    records.sort();
    let mut slots: Vec<_> = state
        .slots
        .iter()
        .flat_map(|(writer, rows)| {
            rows.iter().enumerate().map(move |(at, row)| {
                (
                    *writer,
                    at,
                    row.as_ref()
                        .map(|r| (r.seq, r.fp, r.verdict.code(), r.observed)),
                )
            })
        })
        .collect();
    slots.sort();
    (records, slots)
}

/// The old path, for the differential: every commit starts from fresh staging buffers.
fn fresh_scratch(engine: &Engine) {
    engine.guard().unwrap().scratch = Scratch::default();
}

#[test]
fn reused_staging_answers_and_holds_what_fresh_staging_does() {
    let reused = Engine::new(DATASET, [8; 16], [9; 16], usize::MAX);
    let fresh = Engine::new(DATASET, [8; 16], [9; 16], usize::MAX);
    let keys: Vec<[u8; 2]> = (0..70u8).map(|i| [b'w', i]).collect();
    let wide: Vec<M<'_>> = keys.iter().map(|k| put(NS_D, k, b"wide")).collect();
    type CommitStep<'a> = (u32, (u32, u64, u64), Vec<M<'a>>);
    let script: Vec<CommitStep<'_>> = vec![
        (
            0,
            (0, 0, 0),
            vec![put(NS_A, b"a1", b"one"), put(NS_B, b"b1", b"two")],
        ),
        (
            1,
            (0, 0, 0),
            vec![put(NS_A, b"a1", b"uno"), put(NS_A, b"a2", b"dos")],
        ),
        // A time guard that fails: the verdict is recorded and nothing is applied.
        (
            2,
            (wire::TIME_BEFORE, 0, 1),
            vec![put(NS_C, b"c1", b"never")],
        ),
        (
            3,
            (0, 0, 0),
            vec![delete(NS_B, b"b1"), put(NS_C, b"c1", b"three")],
        ),
        // A commit wider than the kept staging, then a narrow one after it.
        (4, (0, 0, 0), wide.clone()),
        (
            5,
            (0, 0, 0),
            vec![(NS_D, wire::MUTATION_DELETE_RANGE, b"w", b"", 2)],
        ),
        (
            6,
            (0, 0, 0),
            vec![put(NS_A, b"a3", b""), delete(NS_A, b"a2")],
        ),
        // The exhausted generation (armed below) refuses this one after its values are staged.
        (
            7,
            (0, 0, 0),
            vec![put(NS_C, b"c2", b"refused"), put(NS_A, b"a4", b"x")],
        ),
        (8, (0, 0, 0), vec![put(NS_A, b"a4", b"after")]),
        // A replay of slot 8's commit answers its recorded verdict.
        (8, (0, 0, 0), vec![put(NS_A, b"a4", b"after")]),
    ];
    for (step, (slot, guard, mutations)) in script.iter().enumerate() {
        if *slot == 7 {
            for engine in [&reused, &fresh] {
                let mut state = engine.guard().unwrap();
                let generations = state.records.get_mut(&wire::GENERATION_NS).unwrap();
                generations
                    .get_mut(NS_C.as_slice())
                    .unwrap()
                    .copy_from_slice(&u64::MAX.to_le_bytes());
            }
        }
        let request = request(*slot, *guard, mutations);
        fresh_scratch(&fresh);
        let answer = |engine: &Engine| {
            engine
                .commit_req(request.as_bytes(), [*slot as u8; 32], || 100 + step as u64)
                .map(|done| (done.code, done.observed_at, done.authority))
                .map_err(|fail| fail.code())
        };
        let (a, b) = (answer(&reused), answer(&fresh));
        assert_eq!(a, b, "step {step}: the answers differ");
        if *slot == 7 {
            assert!(a.is_err());
            assert_eq!(capacities(&reused), (0, 0, 0));
        } else if *slot == 8 {
            let (counts, puts, _) = capacities(&reused);
            assert!(counts > 0 && puts > 0, "success repopulates useful staging");
        }

        assert_eq!(
            dump(&reused),
            dump(&fresh),
            "step {step}: the states differ"
        );
    }
    let state = reused.guard().unwrap();
    assert!(state.scratch.put_counts.is_empty());
    assert!(state.scratch.puts.is_empty());
    assert!(state.scratch.first.is_empty());
}

pub(crate) fn capacities(engine: &Engine) -> (usize, usize, usize) {
    let state = engine.guard().unwrap();
    assert!(state.scratch.put_counts.is_empty());
    assert!(state.scratch.puts.is_empty());
    assert!(state.scratch.first.is_empty());
    (
        state.scratch.put_counts.capacity(),
        state.scratch.puts.capacity(),
        state.scratch.first.capacity(),
    )
}

#[test]
fn wide_put_staging_reuses_without_a_fixed_entry_limit() {
    let engine = Engine::new(DATASET, [8; 16], [9; 16], usize::MAX);
    let keys: Vec<_> = (0..128u16).map(u16::to_le_bytes).collect();
    let mutations: Vec<_> = keys.iter().map(|k| put(NS_A, k, b"value")).collect();
    assert_eq!(commit(&engine, 0, &mutations), wire::COMMIT_APPLIED);
    assert!(capacities(&engine).1 >= mutations.len());
    let retained = engine.guard().unwrap().scratch.puts.as_ptr();
    let capacity = capacities(&engine).1;
    assert_eq!(commit(&engine, 1, &mutations), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine).1, capacity);
    assert_eq!(engine.guard().unwrap().scratch.puts.as_ptr(), retained);
    let state = engine.guard().unwrap();
    assert_eq!(state.generation(NS_A).unwrap(), 2);
    for key in &keys {
        assert_eq!(state.get(NS_A, key), Some(b"value".as_slice()));
    }
}

#[test]
fn wide_namespace_and_generation_staging_reuses() {
    let engine = Engine::new(DATASET, [8; 16], [9; 16], usize::MAX);
    let mutations = |batch: u64| -> Vec<M<'static>> {
        (0..128u64)
            .map(|i| {
                let mut ns = [0; 16];
                ns[..8].copy_from_slice(&(i + 100).to_le_bytes());
                ns[8..].copy_from_slice(&batch.to_le_bytes());
                put(ns, b"key", b"value")
            })
            .collect()
    };
    let initial = mutations(0);
    assert_eq!(commit(&engine, 0, &initial), wire::COMMIT_APPLIED);
    let initial_capacity = capacities(&engine);
    assert!(initial_capacity.0 >= initial.len());
    assert!(initial_capacity.2 >= initial.len());
    let next = mutations(1);
    assert_eq!(commit(&engine, 1, &next), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), initial_capacity);
    // Established namespaces isolate count reuse from new-generation staging.
    assert_eq!(commit(&engine, 2, &next), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine).0, initial_capacity.0);
    assert_eq!(capacities(&engine).2, 0);
    let state = engine.guard().unwrap();
    for (ns, _, key, value, _) in &next {
        assert_eq!(state.get(*ns, key), Some(*value));
        assert_eq!(state.generation(*ns).unwrap(), 2);
    }
    drop(state);
    // A narrow request releases all three formerly wide buffers.
    assert_eq!(commit(&engine, 3, &next[..1]), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), (0, 0, 0));
    assert_eq!(commit(&engine, 4, &next[..1]), wire::COMMIT_APPLIED);
    let narrow = capacities(&engine);
    assert_eq!(commit(&engine, 5, &next[..1]), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), narrow);
}

#[test]
fn zero_demand_releases_staging_but_replay_preserves_it() {
    let engine = Engine::new(DATASET, [8; 16], [9; 16], usize::MAX);
    let mutations = [put(NS_A, b"key", b"value")];
    assert_eq!(commit(&engine, 0, &mutations), wire::COMMIT_APPLIED);
    let warmed = capacities(&engine);
    assert!(warmed.0 > 0 && warmed.1 > 0 && warmed.2 > 0);
    assert_eq!(commit(&engine, 0, &mutations), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), warmed);
    let malformed = request(1, (u32::MAX, 0, 0), &mutations);
    assert!(engine
        .commit_req(malformed.as_bytes(), [1; 32], || 100)
        .is_err());
    assert_eq!(
        capacities(&engine),
        warmed,
        "pre-staging refusal preserves cached storage"
    );
    assert_eq!(commit(&engine, 1, &[]), wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), (0, 0, 0));
    assert_eq!(commit(&engine, 2, &mutations), wire::COMMIT_APPLIED);
    let rejected = request(3, (wire::TIME_BEFORE, 0, 1), &mutations);
    let answer = engine
        .commit_req(rejected.as_bytes(), [3; 32], || 100)
        .unwrap();
    assert_ne!(answer.code, wire::COMMIT_APPLIED);
    assert_eq!(capacities(&engine), (0, 0, 0));
    let replay = engine
        .commit_req(rejected.as_bytes(), [3; 32], || 101)
        .unwrap();
    assert_eq!(replay.code, answer.code);
    assert_eq!(replay.observed_at, answer.observed_at);
}
