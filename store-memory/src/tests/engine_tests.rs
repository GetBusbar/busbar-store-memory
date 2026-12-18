// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's own cases over raw candidates (STORE-TRANSACTIONS §8 item 18, the memory subset of the SDK store
//! cases), driven through the engine with no host: requests are encoded with the SDK's own records, answers
//! decoded with them. `now` is the argument a test sets.

use crate::engine::{hotpath_tests, Engine, PHYSICAL_VERSION};
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::{Read, Values};

const DATASET: [u8; 16] = [7; 16];
const ATOMIC: [u8; 16] = [6; 16];
const AUTHORITY: [u8; 16] = [5; 16];
const NS: [u8; 16] = [9; 16];
const OTHER: [u8; 16] = [8; 16];
const WRITER: [u8; 16] = [2; 16];

fn engine() -> Engine {
    Engine::new(DATASET, ATOMIC, AUTHORITY, usize::MAX)
}

/// A condition: (namespace, key, expected). `None` = ABSENT.
type Condition = ([u8; 16], Vec<u8>, Option<Vec<u8>>);

enum Mutation {
    Put([u8; 16], Vec<u8>, Vec<u8>),
    Delete([u8; 16], Vec<u8>),
    /// namespace, prefix, exact key length
    Range([u8; 16], Vec<u8>, u64),
}

struct Candidate {
    dataset: [u8; 16],
    writer: [u8; 16],
    op: u8,
    slot: u32,
    seq: u64,
    guard: wire::TimeGuard,
    fences: Vec<Condition>,
    predicates: Vec<Condition>,
    mutations: Vec<Mutation>,
}

fn candidate(op: u8, seq: u64, mutations: Vec<Mutation>) -> Candidate {
    Candidate {
        dataset: DATASET,
        writer: WRITER,
        op,
        slot: 0,
        seq,
        guard: wire::TimeGuard {
            flags: 0,
            _r: 0,
            not_before: 0,
            before: 0,
        },
        fences: vec![],
        predicates: vec![],
        mutations,
    }
}

fn put(key: &[u8], value: &[u8]) -> Mutation {
    Mutation::Put(NS, key.to_vec(), value.to_vec())
}

fn absent(key: &[u8]) -> Condition {
    (NS, key.to_vec(), None)
}

fn exact(key: &[u8], value: &[u8]) -> Condition {
    (NS, key.to_vec(), Some(value.to_vec()))
}

fn condition(w: &mut Reply, record: u16, (ns, key, expected): &Condition) {
    let (tag, tail) = match expected {
        None => (wire::PREDICATE_ABSENT, vec![]),
        Some(value) => (wire::PREDICATE_EXACT, value.clone()),
    };
    let head = wire::PredicateRec {
        namespace: *ns,
        tag,
        key_len: key.len() as u32,
    };
    w.put_pod_tail(record, &head, &[key.as_slice(), tail.as_slice()].concat())
        .expect("a condition fits");
}

fn encode(c: &Candidate) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: c.dataset,
                writer: c.writer,
                operation: [c.op; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: c.slot,
            seq: c.seq,
            guard: c.guard,
        },
    )
    .expect("the head fits");
    for f in &c.fences {
        condition(&mut w, wire::tag::FENCE, f);
    }
    for p in &c.predicates {
        condition(&mut w, wire::tag::PREDICATE, p);
    }
    for m in &c.mutations {
        let (head, tail) = match m {
            Mutation::Put(ns, key, value) => (
                wire::MutationRec {
                    namespace: *ns,
                    tag: wire::MUTATION_PUT,
                    key_len: key.len() as u32,
                    exact_length: 0,
                },
                [key.as_slice(), value.as_slice()].concat(),
            ),
            Mutation::Delete(ns, key) => (
                wire::MutationRec {
                    namespace: *ns,
                    tag: wire::MUTATION_DELETE,
                    key_len: key.len() as u32,
                    exact_length: 0,
                },
                key.clone(),
            ),
            Mutation::Range(ns, prefix, len) => (
                wire::MutationRec {
                    namespace: *ns,
                    tag: wire::MUTATION_DELETE_RANGE,
                    key_len: prefix.len() as u32,
                    exact_length: *len,
                },
                prefix.clone(),
            ),
        };
        w.put_pod_tail(wire::tag::MUTATION, &head, &tail)
            .expect("a mutation fits");
    }
    w.put(wire::tag::RESULT, b"result")
        .expect("the result fits");
    w.as_bytes().to_vec()
}

/// A deterministic stand-in for the host's digest: equal bytes, equal fingerprint.
fn fp_of(bytes: &[u8]) -> [u8; 32] {
    let mut fp = [0u8; 32];
    for (i, b) in bytes.iter().enumerate() {
        fp[i % 32] = fp[i % 32].wrapping_mul(31).wrapping_add(*b);
    }
    fp
}

fn try_commit(e: &Engine, c: &Candidate, now: u64) -> Result<wire::Committed, Fail> {
    let bytes = encode(c);
    let done = e.commit_req(&bytes, fp_of(&bytes), || now)?;
    assert_eq!(
        done.authority, AUTHORITY,
        "every answer names the store's authority"
    );
    Ok(done)
}

fn commit(e: &Engine, c: &Candidate, now: u64) -> wire::Committed {
    try_commit(e, c, now).expect("the commit answers")
}

fn code(e: &Engine, c: &Candidate, now: u64) -> u32 {
    commit(e, c, now).code
}

fn read_at(
    e: &Engine,
    ns: [u8; 16],
    keys: &[&[u8]],
    guard: wire::TimeGuard,
    now: u64,
) -> Option<Vec<Option<Vec<u8>>>> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard,
        },
    )
    .unwrap();
    for key in keys {
        w.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: ns }, key)
            .unwrap();
    }
    let out = e.read_req(w.as_bytes(), || now).expect("the read answers");
    let mut recs = Records::new(out.bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ReadDone>()
        .unwrap();
    assert_eq!((done.observed_at, done.authority), (now, AUTHORITY));
    if done.code == wire::READ_TIME_GUARD_FAILED {
        assert!(
            recs.next_rec().is_none(),
            "a failed guard answers no values"
        );
        return None;
    }
    assert_eq!(done.code, wire::READ_VALUES);
    let mut values = vec![];
    for _ in keys {
        let rec = recs.next_rec().unwrap().unwrap();
        assert_eq!(rec.tag, wire::tag::VALUE);
        let (head, tail) = rec.pod_tail::<wire::ValueRec>().unwrap();
        values.push((head.found == 1).then(|| tail.to_vec()));
    }
    assert!(recs.next_rec().is_none());
    Some(values)
}

fn unguarded() -> wire::TimeGuard {
    wire::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 0,
        before: 0,
    }
}

fn get(e: &Engine, key: &[u8]) -> Option<Vec<u8>> {
    read_at(e, NS, &[key], unguarded(), 100)
        .expect("unguarded")
        .remove(0)
}

struct Page {
    code: u32,
    continuation: u32,
    generation: u64,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    next: Option<Vec<u8>>,
}

fn try_scan(
    e: &Engine,
    ns: [u8; 16],
    prefix: &[u8],
    after: Option<&[u8]>,
    generation: Option<u64>,
    max_rows: u32,
    max_bytes: u64,
) -> Result<Page, Fail> {
    let mut flags = 0;
    if after.is_some() {
        flags |= wire::SCAN_FLAG_AFTER;
    }
    if generation.is_some() {
        flags |= wire::SCAN_FLAG_GENERATION;
    }
    let head = wire::ScanHead {
        dataset: DATASET,
        namespace: ns,
        flags,
        max_rows,
        generation: generation.unwrap_or(0),
        max_bytes,
    };
    scan_page(e, &scan_request(&head, prefix, after))
}

/// A raw scan request: the head as given (any flags, any dataset), the prefix, and the cursor when there is one.
fn scan_request(head: &wire::ScanHead, prefix: &[u8], after: Option<&[u8]>) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(wire::tag::SCAN_HEAD, head).unwrap();
    w.put(wire::tag::SCAN_PREFIX, prefix).unwrap();
    if let Some(after) = after {
        w.put(wire::tag::SCAN_AFTER, after).unwrap();
    }
    w.as_bytes().to_vec()
}

/// Runs one raw scan request and decodes its page.
fn scan_page(e: &Engine, request: &[u8]) -> Result<Page, Fail> {
    let out = e.scan_req(request)?;
    let mut recs = Records::new(out.bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ScanDone>()
        .unwrap();
    let (mut rows, mut next) = (vec![], None);
    while let Some(rec) = recs.next_rec() {
        let rec = rec.unwrap();
        match rec.tag {
            wire::tag::ROW => {
                let (head, tail) = rec.pod_tail::<wire::RowRec>().unwrap();
                let (key, value) = tail.split_at(head.key_len as usize);
                rows.push((key.to_vec(), value.to_vec()));
            }
            wire::tag::NEXT => next = Some(rec.body.to_vec()),
            other => panic!("unexpected record {other:#x}"),
        }
    }
    Ok(Page {
        code: done.code,
        continuation: done.continuation,
        generation: done.generation,
        rows,
        next,
    })
}

fn scan(e: &Engine, prefix: &[u8], after: Option<&[u8]>, max_rows: u32) -> Page {
    try_scan(e, NS, prefix, after, None, max_rows, u64::MAX).expect("the scan answers")
}

fn is_invalid(fail: &Fail) -> bool {
    fail.code() == refused::R_INVALID
}

// ---- the slot mechanic (items 8.1-8.4, 8.9, 8.10) ----

#[test]
fn a_first_commit_applies_and_a_replay_answers_the_recorded_verdict_at_its_original_time() {
    let e = engine();
    let c = candidate(1, 1, vec![put(b"k", b"v")]);
    let applied = commit(&e, &c, 100);
    assert_eq!(
        (applied.code, applied.observed_at),
        (wire::COMMIT_APPLIED, 100)
    );
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
    // The same candidate again, later: the recorded verdict at the recorded time, and nothing re-applied.
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
    let replay = commit(&e, &c, 250);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, 100)
    );
}

#[test]
fn an_equal_sequence_with_other_bytes_is_an_op_id_conflict_and_an_earlier_one_is_stale() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 5, vec![put(b"k", b"1")]), 100),
        wire::COMMIT_APPLIED
    );
    assert_eq!(
        code(&e, &candidate(2, 5, vec![put(b"k", b"2")]), 101),
        wire::COMMIT_OPID_CONFLICT
    );
    assert_eq!(
        code(&e, &candidate(3, 4, vec![put(b"k", b"3")]), 102),
        wire::COMMIT_STALE
    );
    assert_eq!(get(&e, b"k"), Some(b"1".to_vec()), "neither wrote anything");
    // A later sequence on the same slot is a fresh evaluation.
    assert_eq!(
        code(&e, &candidate(4, 6, vec![put(b"k", b"4")]), 103),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b"k"), Some(b"4".to_vec()));
}

#[test]
fn a_recorded_conflict_and_a_recorded_time_guard_failure_replay_as_they_were() {
    let e = engine();
    let mut conflict = candidate(1, 1, vec![put(b"k", b"v")]);
    conflict.predicates = vec![exact(b"k", b"never")];
    assert_eq!(code(&e, &conflict, 100), wire::COMMIT_CONDITION_CONFLICT);
    assert_eq!(code(&e, &conflict, 500), wire::COMMIT_CONDITION_CONFLICT);

    let mut late = candidate(2, 1, vec![put(b"k", b"v")]);
    late.slot = 1;
    late.guard = wire::TimeGuard {
        flags: wire::TIME_BEFORE,
        _r: 0,
        not_before: 0,
        before: 150,
    };
    let applied = commit(&e, &late, 100);
    assert_eq!(
        (applied.code, applied.observed_at),
        (wire::COMMIT_APPLIED, 100)
    );
    let mut late = candidate(3, 1, vec![put(b"k", b"v")]);
    late.slot = 2;
    late.guard = wire::TimeGuard {
        flags: wire::TIME_BEFORE,
        _r: 0,
        not_before: 0,
        before: 150,
    };
    let failed = commit(&e, &late, 200);
    assert_eq!(
        (failed.code, failed.observed_at),
        (wire::COMMIT_TIME_GUARD_FAILED, 200)
    );
    let replay = commit(&e, &late, 900);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_TIME_GUARD_FAILED, 200)
    );
}

#[test]
fn slot_fields_outside_the_bounds_are_refused_and_touch_nothing() {
    let e = engine();
    let mut over = candidate(1, 1, vec![put(b"k", b"v")]);
    over.slot = wire::MAX_SLOTS;
    let mut zero_seq = candidate(2, 0, vec![put(b"k", b"v")]);
    zero_seq.slot = 3;
    let mut fenced_with_seq = candidate(3, 1, vec![put(b"k", b"v")]);
    fenced_with_seq.slot = wire::SLOT_SELF_FENCED;
    for c in [over, zero_seq, fenced_with_seq] {
        let fail = try_commit(&e, &c, 100).expect_err("refused");
        assert!(is_invalid(&fail));
    }
    assert_eq!(get(&e, b"k"), None);
}

#[test]
fn a_self_fenced_commit_applies_without_a_slot_row_and_every_send_evaluates() {
    let e = engine();
    let mut c = candidate(1, 0, vec![put(b"k", b"v")]);
    c.slot = wire::SLOT_SELF_FENCED;
    assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    // No slot row: the same candidate is evaluated again, not replayed.
    c.predicates = vec![absent(b"k")];
    assert_eq!(code(&e, &c, 101), wire::COMMIT_CONDITION_CONFLICT);
}

#[test]
fn a_candidate_for_another_dataset_is_refused() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
    c.dataset = [1; 16];
    assert!(is_invalid(&try_commit(&e, &c, 100).expect_err("refused")));
}

// ---- fences, guard, predicates (M1 steps 3-4) ----

#[test]
fn a_failed_fence_answers_fenced_and_leaves_no_slot_record() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
    c.slot = 1;
    c.fences = vec![exact(b"root", b"r1")];
    assert_eq!(code(&e, &c, 100), wire::COMMIT_FENCED);
    assert_eq!(get(&e, b"k"), None);
    // The same sequence now applies: the fenced send recorded nothing (C2).
    assert_eq!(
        code(&e, &candidate(2, 1, vec![put(b"root", b"r1")]), 101),
        wire::COMMIT_APPLIED
    );
    assert_eq!(code(&e, &c, 102), wire::COMMIT_APPLIED);
}

#[test]
fn a_fence_and_a_predicate_on_one_address_are_independent_sets() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"root", b"r1")]), 100),
        wire::COMMIT_APPLIED
    );
    let mut c = candidate(2, 1, vec![put(b"k", b"v")]);
    c.fences = vec![exact(b"root", b"r1")];
    c.predicates = vec![exact(b"root", b"r1")];
    c.slot = 1;
    assert_eq!(code(&e, &c, 101), wire::COMMIT_APPLIED);
    let warmed = hotpath_tests::capacities(&e);
    assert!(warmed.0 > 0 && warmed.1 > 0);
    // An empty or other value is FENCED, never an error (C3).
    for value in [&b""[..], b"other"] {
        let mut stale = candidate(3, 1, vec![put(b"k", b"w")]);
        stale.slot = 2;
        stale.fences = vec![exact(b"root", value)];
        assert_eq!(code(&e, &stale, 102), wire::COMMIT_FENCED);
        assert_eq!(hotpath_tests::capacities(&e), warmed);
    }
}

#[test]
fn the_time_guard_is_judged_on_the_stores_own_clock_before_any_predicate() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
    c.predicates = vec![exact(b"k", b"absent-so-this-would-conflict")];
    c.guard = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE | wire::TIME_BEFORE,
        _r: 0,
        not_before: 100,
        before: 200,
    };
    assert_eq!(code(&e, &c, 99), wire::COMMIT_TIME_GUARD_FAILED);
    let mut inside = candidate(2, 1, vec![put(b"k", b"v")]);
    inside.slot = 1;
    inside.predicates = c.predicates.clone();
    inside.guard = c.guard;
    // Inside the window the predicate decides.
    assert_eq!(code(&e, &inside, 100), wire::COMMIT_CONDITION_CONFLICT);
    let mut after = candidate(3, 1, vec![put(b"k", b"v")]);
    after.slot = 2;
    after.guard = c.guard;
    assert_eq!(
        code(&e, &after, 200),
        wire::COMMIT_TIME_GUARD_FAILED,
        "the upper bound is exclusive"
    );
}

#[test]
fn predicates_see_the_pre_mutation_state_and_absent_means_never_written() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"1")]);
    c.predicates = vec![absent(b"k")];
    assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    let mut again = candidate(2, 1, vec![put(b"k", b"2")]);
    again.slot = 1;
    again.predicates = vec![absent(b"k")];
    assert_eq!(code(&e, &again, 101), wire::COMMIT_CONDITION_CONFLICT);
    let mut swap = candidate(3, 1, vec![put(b"k", b"3")]);
    swap.slot = 2;
    swap.predicates = vec![exact(b"k", b"1")];
    assert_eq!(code(&e, &swap, 102), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"k"), Some(b"3".to_vec()));
}

// ---- mutations, generations, G1 and G2 ----

#[test]
fn a_put_then_a_delete_leaves_no_key_and_an_empty_value_is_a_value() {
    let e = engine();
    let c = candidate(
        1,
        1,
        vec![
            put(b"a", b"x"),
            Mutation::Delete(NS, b"a".to_vec()),
            put(b"b", b""),
        ],
    );
    assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"a"), None);
    assert_eq!(get(&e, b"b"), Some(vec![]));
}

#[test]
fn a_range_delete_removes_exactly_the_prefix_at_the_exact_length() {
    let e = engine();
    let seed = candidate(
        1,
        1,
        vec![
            put(b"pre", b"0"),
            put(b"pre1", b"1"),
            put(b"pre22", b"2"),
            put(b"other", b"3"),
        ],
    );
    assert_eq!(code(&e, &seed, 100), wire::COMMIT_APPLIED);
    let mut cut = candidate(2, 1, vec![Mutation::Range(NS, b"pre".to_vec(), 4)]);
    cut.slot = 1;
    assert_eq!(code(&e, &cut, 101), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"pre1"), None);
    for kept in [&b"pre"[..], b"pre22", b"other"] {
        assert!(get(&e, kept).is_some(), "{kept:?} stays");
    }
}

#[test]
fn a_range_delete_applies_in_mutation_order_like_every_other_mutation() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"pre1", b"old")]), 100),
        wire::COMMIT_APPLIED
    );
    // STORE-TRANSACTIONS §2.5 M1 step 5 applies the mutations in order, in every store: a key put before the
    // range in the same commit is deleted by it, one put after it stays.
    let mut c = candidate(
        2,
        1,
        vec![
            put(b"pre2", b"new"),
            Mutation::Range(NS, b"pre".to_vec(), 4),
            put(b"pre3", b"after"),
        ],
    );
    c.slot = 1;
    assert_eq!(code(&e, &c, 101), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"pre1"), None);
    assert_eq!(get(&e, b"pre2"), None, "put before the range: deleted");
    assert_eq!(get(&e, b"pre3"), Some(b"after".to_vec()));
}

#[test]
fn each_applied_commit_bumps_the_generation_of_every_namespace_it_mutated_once() {
    let e = engine();
    assert_eq!(scan(&e, b"", None, 10).generation, 0);
    let c = candidate(1, 1, vec![put(b"a", b"1"), put(b"b", b"2")]);
    assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    assert_eq!(
        scan(&e, b"", None, 10).generation,
        1,
        "two puts, one namespace, one bump"
    );
    let mut other = candidate(
        2,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"y".to_vec())],
    );
    other.slot = 1;
    assert_eq!(code(&e, &other, 101), wire::COMMIT_APPLIED);
    assert_eq!(scan(&e, b"", None, 10).generation, 1, "another namespace");
    // A conflict mutates nothing, so it bumps nothing.
    let mut conflict = candidate(3, 1, vec![put(b"a", b"9")]);
    conflict.slot = 2;
    conflict.predicates = vec![absent(b"a")];
    assert_eq!(code(&e, &conflict, 102), wire::COMMIT_CONDITION_CONFLICT);
    assert_eq!(scan(&e, b"", None, 10).generation, 1);
}

#[test]
fn a_generation_condition_reads_the_named_namespaces_generation() {
    let e = engine();
    // Generation 0 is the absence of the record: `scan_guard(NS, 0)` is ABSENT on key NS.
    let mut guard = candidate(
        1,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"y".to_vec())],
    );
    guard.predicates = vec![(wire::GENERATION_NS, NS.to_vec(), None)];
    assert_eq!(code(&e, &guard, 100), wire::COMMIT_APPLIED);
    assert_eq!(
        code(&e, &candidate(2, 2, vec![put(b"a", b"1")]), 101),
        wire::COMMIT_APPLIED
    );
    // NS is now at generation 1: the same guard conflicts, and EXACT(1) holds.
    let mut stale = candidate(
        3,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"z".to_vec())],
    );
    stale.slot = 1;
    stale.predicates = vec![(wire::GENERATION_NS, NS.to_vec(), None)];
    assert_eq!(code(&e, &stale, 102), wire::COMMIT_CONDITION_CONFLICT);
    let mut current = candidate(
        4,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"z".to_vec())],
    );
    current.slot = 2;
    current.predicates = vec![(
        wire::GENERATION_NS,
        NS.to_vec(),
        Some(1u64.to_le_bytes().to_vec()),
    )];
    assert_eq!(code(&e, &current, 103), wire::COMMIT_APPLIED);
}

#[test]
fn a_slot_namespace_delete_range_closes_exactly_that_writers_slot_rows() {
    let e = engine();
    let other_writer = [3; 16];
    let a = candidate(1, 1, vec![put(b"a", b"1")]);
    let mut b = candidate(2, 1, vec![put(b"b", b"2")]);
    b.writer = other_writer;
    assert_eq!(code(&e, &a, 100), wire::COMMIT_APPLIED);
    assert_eq!(code(&e, &b, 100), wire::COMMIT_APPLIED);
    // Closure by a third writer (a self-closure is core's `admit` refusal, never the store's concern).
    let mut close = candidate(
        9,
        0,
        vec![Mutation::Range(wire::SLOT_NS, WRITER.to_vec(), 20)],
    );
    close.writer = [4; 16];
    close.slot = wire::SLOT_SELF_FENCED;
    assert_eq!(code(&e, &close, 101), wire::COMMIT_APPLIED);
    // The closed writer's row is gone: its old candidate evaluates fresh again. The other writer still replays.
    let mut again = candidate(1, 1, vec![put(b"a", b"1")]);
    again.predicates = vec![absent(b"a")];
    assert_eq!(
        code(&e, &again, 102),
        wire::COMMIT_CONDITION_CONFLICT,
        "evaluated, not replayed"
    );
    let replay = commit(&e, &b, 103);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, 100)
    );
}

#[test]
fn slot_rows_never_sit_in_the_records_home() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"a", b"1")]), 100),
        wire::COMMIT_APPLIED
    );
    let page = try_scan(&e, wire::SLOT_NS, b"", None, None, 10, u64::MAX).expect("answers");
    assert!(page.rows.is_empty());
    let read = read_at(&e, wire::SLOT_NS, &[&WRITER[..]], unguarded(), 100).expect("unguarded");
    assert_eq!(read, vec![None]);
}

#[test]
fn the_sdk_decode_refuses_the_g2_shapes_before_the_engine_writes_anything() {
    let e = engine();
    let shapes = [
        Mutation::Put(wire::SLOT_NS, WRITER.to_vec(), b"x".to_vec()),
        Mutation::Delete(wire::SLOT_NS, vec![0; 20]),
        Mutation::Range(wire::SLOT_NS, WRITER.to_vec(), 21),
        Mutation::Range(wire::SLOT_NS, vec![], 20),
        Mutation::Range(wire::SLOT_NS, vec![1; 15], 20),
        Mutation::Put(wire::GENERATION_NS, NS.to_vec(), vec![1; 8]),
        Mutation::Delete(wire::GENERATION_NS, NS.to_vec()),
    ];
    for (i, m) in shapes.into_iter().enumerate() {
        let c = candidate(i as u8 + 1, 1, vec![m]);
        assert!(try_commit(&e, &c, 100).is_err(), "shape {i}");
    }
    for key in [vec![], vec![1; 15], vec![1; 17], vec![1; 32]] {
        let mut c = candidate(20, 1, vec![put(b"k", b"v")]);
        c.predicates = vec![(wire::GENERATION_NS, key, None)];
        assert!(try_commit(&e, &c, 100).is_err());
    }
    assert_eq!(get(&e, b"k"), None);
}

// ---- read and scan ----

#[test]
fn a_read_names_a_value_per_address_in_order_and_the_guard_can_refuse_it() {
    let e = engine();
    assert_eq!(
        code(
            &e,
            &candidate(1, 1, vec![put(b"a", b"1"), put(b"c", b"")]),
            100
        ),
        wire::COMMIT_APPLIED
    );
    let got = read_at(&e, NS, &[b"c", b"missing", b"a"], unguarded(), 100).expect("unguarded");
    assert_eq!(got, vec![Some(vec![]), None, Some(b"1".to_vec())]);
    let late = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE,
        _r: 0,
        not_before: 500,
        before: 0,
    };
    assert_eq!(read_at(&e, NS, &[b"a"], late, 100), None);
}

#[test]
fn a_read_of_more_addresses_than_fit_on_the_stack_answers_each_in_order() {
    let e = engine();
    seed(&e, &[b"k0", b"k2", b"k3", b"k5", b"k6"]);
    // Four addresses sit in the read's stack places; the fifth and later spill to its list.
    let keys: [&[u8]; 7] = [b"k0", b"k1", b"k2", b"k3", b"k4", b"k5", b"k6"];
    for count in 0..=keys.len() {
        let got = read_at(&e, NS, &keys[..count], unguarded(), 100).expect("unguarded");
        let want: Vec<Option<Vec<u8>>> = keys[..count]
            .iter()
            .map(|key| (*key != b"k1" && *key != b"k4").then(|| key.to_vec()))
            .collect();
        assert_eq!(got, want, "{count} addresses");
    }
}

#[test]
fn read_sizing_stops_at_the_first_record_over_the_reply_limit() {
    use crate::engine::{read_room, OUT_MAX};
    use busbar_plugin_sdk::fail::failed;

    let value = vec![0; OUT_MAX / 2];
    let values = [Some(value.as_slice()); 2]
        .into_iter()
        .chain(std::iter::from_fn(|| {
            panic!("sizing continued past the limit")
        }));
    assert_eq!(read_room(values).unwrap_err().code(), failed::F_LIMIT);
}

#[test]
fn a_read_longer_than_its_stack_places_writes_exactly_the_answer_it_sized() {
    let e = engine();
    let seeded: [(&[u8], &[u8]); 3] = [(b"k0", b"zero"), (b"empty", b""), (b"k2", b"two-two")];
    let puts = seeded.iter().map(|(k, v)| put(k, v)).collect();
    assert_eq!(code(&e, &candidate(1, 1, puts), 100), wire::COMMIT_APPLIED);
    let found = |key: &[u8]| {
        seeded
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_vec())
    };
    // Found, missing, empty and repeated addresses, on both sides of the stack places.
    let pool: [&[u8]; 4] = [b"k0", b"missing", b"empty", b"k2"];
    for count in 0..=13 {
        let keys: Vec<&[u8]> = (0..count).map(|i| pool[i % pool.len()]).collect();
        let want: Vec<Option<Vec<u8>>> = keys.iter().map(|&key| found(key)).collect();
        let got = read_at(&e, NS, &keys, unguarded(), 100).expect("unguarded");
        assert_eq!(got, want, "{count} addresses");
        let request = read_request(DATASET, &keys);
        let mut out = Values::new();
        e.read(&Read::parse(&request).unwrap(), || 100, &mut out)
            .unwrap();
        assert_eq!(
            out.bytes().len(),
            crate::engine::read_room(want.iter().map(Option::as_deref)).unwrap(),
            "{count} addresses: the answer is the size it reserved"
        );
    }
}

fn seed(e: &Engine, keys: &[&[u8]]) {
    let puts = keys.iter().map(|k| put(k, k)).collect();
    assert_eq!(code(e, &candidate(100, 1, puts), 100), wire::COMMIT_APPLIED);
}

#[test]
fn scan_orders_raw_bytes_and_continues_after_an_exclusive_cursor() {
    let e = engine();
    seed(&e, &[b"b", b"a", b"ab", b"\xff", b"c"]);
    let page = scan(&e, b"", None, 3);
    assert_eq!(page.code, wire::SCAN_PAGE);
    assert_eq!(
        page.rows
            .iter()
            .map(|(k, _)| k.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"a"[..], b"ab", b"b"]
    );
    assert_eq!(page.continuation, wire::SCAN_CONTINUE);
    assert_eq!(page.next.as_deref(), Some(&b"b"[..]));
    let tail =
        try_scan(&e, NS, b"", Some(b"b"), Some(page.generation), 10, u64::MAX).expect("continues");
    assert_eq!(
        tail.rows
            .iter()
            .map(|(k, _)| k.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"c"[..], b"\xff"]
    );
    assert_eq!((tail.continuation, tail.next), (wire::SCAN_EXHAUSTED, None));
    let prefixed = scan(&e, b"a", None, 10);
    assert_eq!(prefixed.rows.len(), 2);
}

#[test]
fn a_prefixed_scan_seeks_past_a_cursor_inside_or_outside_the_prefix() {
    let e = engine();
    seed(&e, &[b"a", b"pa", b"pc", b"z"]);
    for (cursor, want) in [
        (b"a".as_slice(), vec![b"pa", b"pc"]),
        (b"pb", vec![b"pc"]),
        (b"z", vec![]),
    ] {
        let page = try_scan(&e, NS, b"p", Some(cursor), Some(1), 10, u64::MAX).unwrap();
        let keys: Vec<_> = page.rows.iter().map(|(key, _)| key.as_slice()).collect();
        assert_eq!(keys, want);
        assert_eq!(page.continuation, wire::SCAN_EXHAUSTED);
    }
}

#[test]
fn a_continued_scan_whose_generation_moved_is_stale_unless_it_allows_change() {
    let e = engine();
    seed(&e, &[b"a", b"b"]);
    let page = scan(&e, b"", None, 1);
    let mut next = candidate(2, 1, vec![put(b"z", b"z")]);
    next.slot = 1;
    assert_eq!(code(&e, &next, 101), wire::COMMIT_APPLIED);
    let stale =
        try_scan(&e, NS, b"", Some(b"a"), Some(page.generation), 10, u64::MAX).expect("answers");
    assert_eq!(stale.code, wire::SCAN_STALE);
    assert!(stale.rows.is_empty());
    assert_eq!(stale.generation, page.generation + 1);
    // A continuation with a cursor but no generation, and a zero page, are refused.
    assert!(is_invalid(
        &try_scan(&e, NS, b"", Some(b"a"), None, 10, u64::MAX)
            .err()
            .expect("refused")
    ));
    assert!(is_invalid(
        &try_scan(&e, NS, b"", None, None, 0, u64::MAX)
            .err()
            .expect("refused")
    ));
    assert!(is_invalid(
        &try_scan(&e, NS, b"", None, None, 10, 0)
            .err()
            .expect("refused")
    ));
}

#[test]
fn the_byte_budget_never_gives_a_false_exhaustion_or_an_oversized_page() {
    let e = engine();
    // Each row costs key + value = 2 + 2 bytes.
    seed(&e, &[b"aa", b"bb", b"cc"]);
    let page = try_scan(&e, NS, b"", None, None, 10, 8).expect("answers");
    assert_eq!(page.rows.len(), 2, "two rows fit in 8 bytes");
    assert_eq!(page.continuation, wire::SCAN_CONTINUE);
    assert_eq!(page.next.as_deref(), Some(&b"bb"[..]));
    let exact = try_scan(&e, NS, b"", None, None, 10, 12).expect("answers");
    assert_eq!(
        (exact.rows.len(), exact.continuation),
        (3, wire::SCAN_EXHAUSTED)
    );
    // One row larger than the whole budget: nothing can be paged, so the scan is refused, not "exhausted".
    assert!(is_invalid(
        &try_scan(&e, NS, b"", None, None, 10, 3)
            .err()
            .expect("refused")
    ));
}

#[test]
fn bounded_page_selection_matches_a_full_sort_on_every_page() {
    let e = engine();
    let keys: Vec<Vec<u8>> = (0u8..40).map(|i| vec![b'k', i.wrapping_mul(37)]).collect();
    let puts = keys.iter().map(|k| put(k, b"v")).collect();
    assert_eq!(code(&e, &candidate(1, 1, puts), 100), wire::COMMIT_APPLIED);
    let mut sorted = keys.clone();
    sorted.sort();
    for size in [1u32, 3, 7, 40, 64] {
        let (mut seen, mut after, mut generation): (Vec<Vec<u8>>, Option<Vec<u8>>, Option<u64>) =
            (vec![], None, None);
        loop {
            let page =
                try_scan(&e, NS, b"k", after.as_deref(), generation, size, u64::MAX).expect("page");
            generation = Some(page.generation);
            seen.extend(page.rows.iter().map(|(k, _)| k.clone()));
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, sorted, "page size {size}");
    }
}

// ---- facts and the budget ----

#[test]
fn info_states_an_ephemeral_dataset_and_clock_answers_the_same_authority() {
    let e = engine();
    let info = e.info_rec();
    assert_eq!(
        (info.dataset, info.atomic_domain, info.clock_authority),
        (DATASET, ATOMIC, AUTHORITY)
    );
    assert_eq!(info.physical_version, PHYSICAL_VERSION);
    assert_eq!(info.durability, wire::DUR_EPHEMERAL);
    let clock = e.clock_req(&DATASET, 1234).expect("the clock answers");
    assert_eq!((clock.observed_at, clock.authority), (1234, AUTHORITY));
    assert!(e.clock_req(&[1; 16], 1).is_err());
    assert!(e.clock_req(&[1; 3], 1).is_err());
}

#[test]
fn a_request_over_the_input_budget_is_refused_before_it_is_decoded() {
    let small = candidate(2, 1, vec![]);
    let tight = Engine::new(DATASET, ATOMIC, AUTHORITY, encode(&small).len());
    assert_eq!(
        code(&tight, &small, 100),
        wire::COMMIT_APPLIED,
        "exactly the budget is accepted"
    );
    let big = candidate(1, 1, vec![put(b"k", &[0; 200])]);
    assert!(is_invalid(
        &try_commit(&tight, &big, 100).expect_err("refused")
    ));
}

#[test]
fn condition_only_namespaces_never_become_generation_targets() {
    let e = engine();
    let mut c = candidate(1, 1, vec![]);
    c.fences = vec![absent(b"fence")];
    c.predicates = vec![(wire::GENERATION_NS, OTHER.to_vec(), None)];
    assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    for namespace in [NS, OTHER, wire::GENERATION_NS] {
        assert_eq!(
            try_scan(&e, namespace, b"", None, None, 10, u64::MAX)
                .unwrap()
                .generation,
            0,
            "conditions alone do not advance generations"
        );
    }
}

#[test]
fn mixed_namespace_plan_preserves_mutation_input_order_and_unique_generations() {
    let e = engine();
    let mut c = candidate(
        1,
        1,
        vec![
            put(b"k", b"first"),
            Mutation::Put(OTHER, b"k".to_vec(), b"other".to_vec()),
            put(b"k", b"last"),
        ],
    );
    c.fences = vec![(wire::GENERATION_NS, NS.to_vec(), None)];
    c.predicates = vec![(OTHER, b"absent".to_vec(), None), absent(b"k")];
    assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"k"), Some(b"last".to_vec()));
    for namespace in [NS, OTHER] {
        assert_eq!(
            try_scan(&e, namespace, b"", None, None, 10, u64::MAX)
                .unwrap()
                .generation,
            1,
            "each mutated namespace advances exactly once"
        );
    }
    assert_eq!(
        try_scan(&e, wire::GENERATION_NS, b"", None, None, 10, u64::MAX)
            .unwrap()
            .generation,
        1,
        "one commit changed both generation records"
    );
}

#[test]
fn a_pinned_generation_scan_detects_an_intervening_record_update() {
    let e = engine();
    let metadata = wire::GENERATION_NS;
    let seed = candidate(
        1,
        1,
        vec![put(b"k", b"old"), Mutation::Delete(OTHER, b"x".to_vec())],
    );
    assert_eq!(code(&e, &seed, 100), wire::COMMIT_APPLIED);
    let first = try_scan(&e, metadata, b"", None, None, 1, u64::MAX).unwrap();
    assert_eq!(first.next.as_deref(), Some(OTHER.as_slice()));
    let tail = || {
        try_scan(
            &e,
            metadata,
            b"",
            first.next.as_deref(),
            Some(first.generation),
            1,
            u64::MAX,
        )
        .unwrap()
    };
    assert_eq!(code(&e, &seed, 101), wire::COMMIT_APPLIED);
    assert_eq!(
        tail().rows,
        vec![(NS.to_vec(), 1u64.to_le_bytes().to_vec())]
    );
    let update = candidate(2, 2, vec![put(b"k", b"new")]);
    assert_eq!(code(&e, &update, 102), wire::COMMIT_APPLIED);
    let stale = tail();
    assert_eq!(stale.code, wire::SCAN_STALE);
    assert_eq!(stale.generation, first.generation + 1);
    assert!(stale.rows.is_empty() && stale.next.is_none());
    let current = try_scan(&e, metadata, b"", None, None, 10, u64::MAX).unwrap();
    assert_eq!(
        current.rows,
        vec![
            (OTHER.to_vec(), 1u64.to_le_bytes().to_vec()),
            (NS.to_vec(), 2u64.to_le_bytes().to_vec())
        ]
    );
}

// ---- audit regressions ----

/// Core asks for 32 MiB scan pages; one answer holds 16 MiB. A page stops at the answer's limit and continues,
/// never failing a scan a shorter page answers.
#[test]
fn a_scan_page_stops_at_the_reply_limit_instead_of_failing() {
    let e = engine();
    let value = vec![0xA5u8; 4 << 20];
    for i in 0u8..5 {
        let c = candidate(i, u64::from(i) + 1, vec![put(&[b'k', i], &value)]);
        assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    }
    let first = try_scan(&e, NS, b"", None, None, 10, 32 << 20).expect("a page, not a failure");
    assert_eq!(first.code, wire::SCAN_PAGE);
    assert_eq!(
        first.rows.len(),
        3,
        "three 4 MiB rows fit in one answer, four do not"
    );
    assert_eq!(first.continuation, wire::SCAN_CONTINUE);
    let next = first.next.clone().expect("a cursor");
    let rest = try_scan(
        &e,
        NS,
        b"",
        Some(&next),
        Some(first.generation),
        10,
        32 << 20,
    )
    .expect("the continuation answers");
    assert_eq!(
        (rest.rows.len(), rest.continuation),
        (2, wire::SCAN_EXHAUSTED)
    );
    let keys: Vec<Vec<u8>> = first
        .rows
        .iter()
        .chain(&rest.rows)
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(keys, (0u8..5).map(|i| vec![b'k', i]).collect::<Vec<_>>());
    assert!(first
        .rows
        .iter()
        .chain(&rest.rows)
        .all(|(_, v)| *v == value));
}

fn read_request(dataset: [u8; 16], keys: &[&[u8]]) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset,
            guard: unguarded(),
        },
    )
    .unwrap();
    for key in keys {
        w.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: NS }, key)
            .unwrap();
    }
    w.as_bytes().to_vec()
}

fn scan_head(dataset: [u8; 16], flags: u32, generation: u64) -> wire::ScanHead {
    wire::ScanHead {
        dataset,
        namespace: NS,
        flags,
        max_rows: 10,
        generation,
        max_bytes: u64::MAX,
    }
}

#[test]
fn a_read_or_scan_over_the_input_budget_is_refused() {
    let read = read_request(DATASET, &[b"k"]);
    let tight = Engine::new(DATASET, ATOMIC, AUTHORITY, read.len());
    assert!(
        tight.read_req(&read, || 1).is_ok(),
        "exactly the budget is accepted"
    );
    let longer = read_request(DATASET, &[b"k", b"l"]);
    let refused = tight.read_req(&longer, || 1).err();
    assert!(is_invalid(&refused.expect("refused")));
    let scan = scan_request(&scan_head(DATASET, 0, 0), b"", None);
    let tight = Engine::new(DATASET, ATOMIC, AUTHORITY, scan.len());
    assert!(
        scan_page(&tight, &scan).is_ok(),
        "exactly the budget is accepted"
    );
    let longer = scan_request(&scan_head(DATASET, 0, 0), &[b'p'; 64], None);
    assert!(is_invalid(
        &scan_page(&tight, &longer).err().expect("refused")
    ));
}

#[test]
fn a_read_or_scan_for_another_dataset_is_refused() {
    let e = engine();
    seed(&e, &[b"k"]);
    let read = read_request([1; 16], &[b"k"]);
    let refused = e.read_req(&read, || 1).err();
    assert!(is_invalid(&refused.expect("refused")));
    let scan = scan_request(&scan_head([1; 16], 0, 0), b"", None);
    assert!(is_invalid(&scan_page(&e, &scan).err().expect("refused")));
}

#[test]
fn a_continued_scan_that_allows_change_pages_across_a_moved_generation() {
    let e = engine();
    seed(&e, &[b"a", b"b"]);
    let page = scan(&e, b"", None, 1);
    let mut next = candidate(2, 1, vec![put(b"z", b"z")]);
    next.slot = 1;
    assert_eq!(code(&e, &next, 101), wire::COMMIT_APPLIED);
    let pinned = wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE;
    let live = scan_page(
        &e,
        &scan_request(
            &scan_head(DATASET, pinned, page.generation),
            b"",
            Some(b"a"),
        ),
    )
    .expect("answers");
    assert_eq!(live.code, wire::SCAN_PAGE, "allow_change is never stale");
    assert_eq!(
        live.rows
            .iter()
            .map(|(k, _)| k.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"b"[..], b"z"]
    );
    assert_eq!(live.generation, page.generation + 1);
    // With allow_change a cursor needs no generation.
    let unpinned = wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_ALLOW_CHANGE;
    assert!(scan_page(
        &e,
        &scan_request(&scan_head(DATASET, unpinned, 0), b"", Some(b"a"))
    )
    .is_ok());
    // A flag bit the wire does not define is a malformed request.
    assert!(scan_page(&e, &scan_request(&scan_head(DATASET, 8, 0), b"", None)).is_err());
}

#[test]
fn a_prefixed_scan_keeps_its_lookahead_under_a_tight_byte_budget() {
    let e = engine();
    // Empty values: the key `pp` costs exactly the prefix length, so max_bytes 2 holds one row and the page
    // must still see that more remain.
    let puts = [&b"pp"[..], b"ppa", b"ppb"]
        .iter()
        .map(|k| put(k, b""))
        .collect();
    assert_eq!(code(&e, &candidate(1, 1, puts), 100), wire::COMMIT_APPLIED);
    let page = try_scan(&e, NS, b"pp", None, None, 10, 2).expect("answers");
    assert_eq!(page.rows.len(), 1);
    assert_eq!(
        (page.continuation, page.next.as_deref()),
        (wire::SCAN_CONTINUE, Some(&b"pp"[..])),
        "no false exhaustion"
    );
    let (mut seen, mut after, mut generation) = (vec![], None::<Vec<u8>>, None);
    loop {
        let page = try_scan(&e, NS, b"pp", after.as_deref(), generation, 10, 3).expect("page");
        generation = Some(page.generation);
        seen.extend(page.rows.into_iter().map(|(k, _)| k));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, vec![b"pp".to_vec(), b"ppa".to_vec(), b"ppb".to_vec()]);
}

#[test]
fn a_delete_only_commit_advances_the_generation_of_its_namespace() {
    let e = engine();
    seed(&e, &[b"a", b"b"]);
    let before = scan(&e, b"", None, 10).generation;
    let mut delete = candidate(2, 1, vec![Mutation::Delete(NS, b"a".to_vec())]);
    delete.slot = 1;
    assert_eq!(code(&e, &delete, 101), wire::COMMIT_APPLIED);
    assert_eq!(scan(&e, b"", None, 10).generation, before + 1);
    let mut range = candidate(3, 1, vec![Mutation::Range(NS, b"".to_vec(), 1)]);
    range.slot = 2;
    assert_eq!(code(&e, &range, 102), wire::COMMIT_APPLIED);
    let after = scan(&e, b"", None, 10);
    assert_eq!(
        after.generation,
        before + 2,
        "a range delete advances it too"
    );
    assert!(
        after.rows.is_empty(),
        "the emptied namespace reads as empty"
    );
}

/// Two rows that fill the answer to its last byte, a third after them: NEXT (for the second row's 64-byte key)
/// no longer fits, so the page gives the second row back and ends at the first, whose cursor does fit.
#[test]
fn a_page_gives_back_its_last_row_when_the_cursor_would_not_fit() {
    use busbar_plugin_sdk::records::record_size;
    let row =
        |key: usize, value: usize| record_size(size_of::<wire::RowRec>() + key + value).unwrap();
    let done = record_size(size_of::<wire::ScanDone>()).unwrap();
    let long_key = vec![b'b'; 64];
    let second = 8 << 20;
    // The first row takes exactly what the head and the second row leave.
    let first = (1..).find(|v| done + row(1, *v) + row(64, second) == crate::engine::OUT_MAX);
    let first = first.expect("an exact fill exists");
    assert!(
        done + row(1, first) + row(64, second) + record_size(64).unwrap() > crate::engine::OUT_MAX
    );
    let e = engine();
    for (seq, (key, len)) in [
        (b"a".to_vec(), first),
        (long_key.clone(), second),
        (b"c".to_vec(), 1),
    ]
    .into_iter()
    .enumerate()
    {
        let c = candidate(seq as u8, seq as u64 + 1, vec![put(&key, &vec![0x5A; len])]);
        assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    }
    let page = try_scan(&e, NS, b"", None, None, 2, u64::MAX).expect("a page, not a failure");
    assert_eq!(
        page.rows.len(),
        1,
        "the second row went back for the cursor"
    );
    assert_eq!(
        (page.continuation, page.next.as_deref()),
        (wire::SCAN_CONTINUE, Some(&b"a"[..]))
    );
    let rest =
        try_scan(&e, NS, b"", Some(b"a"), Some(page.generation), 2, u64::MAX).expect("continues");
    assert_eq!(
        rest.rows.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        vec![long_key, b"c".to_vec()]
    );
    assert_eq!(rest.continuation, wire::SCAN_EXHAUSTED);
}

fn guarded(flags: u32, not_before: u64, before: u64) -> wire::TimeGuard {
    wire::TimeGuard {
        flags,
        _r: 0,
        not_before,
        before,
    }
}

#[test]
fn a_time_guard_with_an_undefined_flag_is_malformed_and_a_disabled_bound_is_ignored() {
    let e = engine();
    seed(&e, &[b"k"]);
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard: guarded(4, 0, 0),
        },
    )
    .unwrap();
    assert!(e.read_req(w.as_bytes(), || 100).is_err());
    let mut c = candidate(2, 1, vec![put(b"x", b"y")]);
    c.slot = 1;
    c.guard = guarded(4, 0, 0);
    assert!(try_commit(&e, &c, 100).is_err());
    c.guard = unguarded();
    assert_eq!(
        code(&e, &c, 100),
        wire::COMMIT_APPLIED,
        "the malformed send recorded nothing"
    );
    // Bounds whose flags are clear bound nothing.
    let open = read_at(&e, NS, &[b"k"], guarded(0, u64::MAX, 0), 100);
    assert_eq!(open, Some(vec![Some(b"k".to_vec())]));
}

#[test]
fn metric_records_in_a_read_or_scan_are_skipped() {
    use busbar_plugin_sdk::records::tag::METRIC;
    let e = engine();
    seed(&e, &[b"k"]);
    let mut w = Reply::new();
    w.put(METRIC, b"m").unwrap();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard: unguarded(),
        },
    )
    .unwrap();
    w.put(METRIC, b"m").unwrap();
    w.put_pod_tail(
        wire::tag::ADDRESS,
        &wire::AddressRec { namespace: NS },
        b"k",
    )
    .unwrap();
    assert!(e.read_req(w.as_bytes(), || 100).is_ok());
    let mut w = Reply::new();
    w.put_pod(wire::tag::SCAN_HEAD, &scan_head(DATASET, 0, 0))
        .unwrap();
    w.put(METRIC, b"m").unwrap();
    w.put(wire::tag::SCAN_PREFIX, b"").unwrap();
    w.put(METRIC, b"m").unwrap();
    let page = scan_page(&e, w.as_bytes()).expect("a page");
    assert_eq!(page.rows, vec![(b"k".to_vec(), b"k".to_vec())]);
}

/// The bytes of a request `build` writes.
fn records(build: impl FnOnce(&mut Reply)) -> Vec<u8> {
    let mut w = Reply::new();
    build(&mut w);
    w.as_bytes().to_vec()
}

#[test]
fn a_malformed_read_or_scan_stream_is_refused() {
    let e = engine();
    let head = wire::ReadHead {
        dataset: DATASET,
        guard: unguarded(),
    };
    let reads = [
        ("no head", records(|_| {})),
        (
            "an address before the head",
            records(|w| {
                w.put_pod_tail(
                    wire::tag::ADDRESS,
                    &wire::AddressRec { namespace: NS },
                    b"k",
                )
                .unwrap();
            }),
        ),
        (
            "a stray tag among the addresses",
            records(|w| {
                w.put_pod(wire::tag::READ_HEAD, &head).unwrap();
                w.put(wire::tag::SCAN_PREFIX, b"k").unwrap();
            }),
        ),
        (
            "an address shorter than its namespace",
            records(|w| {
                w.put_pod(wire::tag::READ_HEAD, &head).unwrap();
                w.put(wire::tag::ADDRESS, b"short").unwrap();
            }),
        ),
    ];
    for (case, request) in reads {
        assert!(e.read_req(&request, || 100).is_err(), "{case}");
    }
    let scans = [
        (
            "no prefix",
            records(|w| {
                w.put_pod(wire::tag::SCAN_HEAD, &scan_head(DATASET, 0, 0))
                    .unwrap();
            }),
        ),
        (
            "a cursor the flags do not announce",
            records(|w| {
                w.put_pod(wire::tag::SCAN_HEAD, &scan_head(DATASET, 0, 0))
                    .unwrap();
                w.put(wire::tag::SCAN_PREFIX, b"").unwrap();
                w.put(wire::tag::SCAN_AFTER, b"a").unwrap();
            }),
        ),
    ];
    for (case, request) in scans {
        assert!(scan_page(&e, &request).is_err(), "{case}");
    }
}

/// M17's crash case, on the engine itself: the commit's one native write (`FB_ATOMIC_COMMIT`) is cut at each of its
/// two cut points through the engine's own `Cut`. Before the write nothing is applied (the retry applies it fresh, at
/// its own time); after it everything is applied and only the answer is lost (the retry replays the recorded verdict
/// at the first time). A dataset of its own, so no other test's commit takes the armed cut.
#[test]
fn a_commit_cut_at_either_native_write_point_leaves_none_or_all_of_it() {
    use crate::engine::cut;
    use busbar_plugin_sdk::fail::failed;
    const CUT: [u8; 16] = [0xC1; 16];
    for (writes, retry_observed_at) in [(0usize, 200u64), (1usize, 100u64)] {
        let e = Engine::new(CUT, ATOMIC, AUTHORITY, usize::MAX);
        let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
        c.dataset = CUT;
        cut::arm(CUT, writes);
        let lost = try_commit(&e, &c, 100).expect_err("the cut commit's answer is lost");
        assert_eq!(lost.code(), failed::F_UNAVAILABLE, "writes {writes}");
        let check_state = |generation| {
            let page = scan_page(&e, &scan_request(&scan_head(CUT, 0, 0), b"", None)).unwrap();
            assert_eq!(page.generation, generation, "writes {writes}");
            let expected = if generation == 0 {
                vec![]
            } else {
                vec![(b"k".to_vec(), b"v".to_vec())]
            };
            assert_eq!(page.rows, expected, "writes {writes}");
        };
        check_state(writes as u64);
        let retried = commit(&e, &c, 200);
        assert_eq!(
            (retried.code, retried.observed_at),
            (wire::COMMIT_APPLIED, retry_observed_at),
            "writes {writes}"
        );
        check_state(1);
    }
}

/// codeaudit round 1: a range delete matches on the prefix as well as the exact length, so a same-length key with another prefix survives.
#[test]
fn a_range_delete_spares_a_key_of_the_exact_length_with_another_prefix() {
    let e = engine();
    let seed = candidate(1, 1, vec![put(b"pre1", b"1"), put(b"xyz9", b"2")]);
    assert_eq!(code(&e, &seed, 100), wire::COMMIT_APPLIED);
    let mut cut = candidate(2, 1, vec![Mutation::Range(NS, b"pre".to_vec(), 4)]);
    cut.slot = 1;
    assert_eq!(code(&e, &cut, 101), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"pre1"), None, "the matching key is deleted");
    assert_eq!(
        get(&e, b"xyz9"),
        Some(b"2".to_vec()),
        "the same-length key with another prefix stays"
    );
}

/// codeaudit round 1: a commit needs every predicate to hold, so one failing predicate among passing ones conflicts and applies nothing.
#[test]
fn one_failing_predicate_among_passing_ones_conflicts_and_applies_nothing() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"root", b"r1")]), 100),
        wire::COMMIT_APPLIED
    );
    for (slot, predicates) in [
        (1, vec![exact(b"root", b"r1"), exact(b"nope", b"x")]),
        (2, vec![exact(b"nope", b"x"), exact(b"root", b"r1")]),
    ] {
        let mut c = candidate(2, 1, vec![put(b"k", b"v")]);
        c.slot = slot;
        c.predicates = predicates;
        assert_eq!(code(&e, &c, 101), wire::COMMIT_CONDITION_CONFLICT);
        assert_eq!(get(&e, b"k"), None, "nothing applied");
    }
}

/// codeaudit round 1: a commit needs every fence to hold, so one failing fence among passing ones answers FENCED and applies nothing.
#[test]
fn one_failing_fence_among_passing_ones_answers_fenced_and_applies_nothing() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"root", b"r1")]), 100),
        wire::COMMIT_APPLIED
    );
    for (slot, fences) in [
        (1, vec![exact(b"root", b"r1"), exact(b"nope", b"x")]),
        (2, vec![exact(b"nope", b"x"), exact(b"root", b"r1")]),
    ] {
        let mut c = candidate(2, 1, vec![put(b"k", b"v")]);
        c.slot = slot;
        c.fences = fences;
        assert_eq!(code(&e, &c, 101), wire::COMMIT_FENCED);
        assert_eq!(get(&e, b"k"), None, "nothing applied");
    }
}

/// codeaudit round 1: an OPID_CONFLICT or STALE answer leaves the slot row alone, so the original candidate still replays APPLIED.
#[test]
fn a_conflict_or_stale_answer_leaves_the_slot_row_untouched() {
    let e = engine();
    let original = candidate(1, 5, vec![put(b"k", b"1")]);
    assert_eq!(code(&e, &original, 100), wire::COMMIT_APPLIED);
    assert_eq!(
        code(&e, &candidate(2, 5, vec![put(b"k", b"2")]), 101),
        wire::COMMIT_OPID_CONFLICT
    );
    assert_eq!(
        code(&e, &candidate(3, 4, vec![put(b"k", b"3")]), 102),
        wire::COMMIT_STALE
    );
    let replay = commit(&e, &original, 103);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, 100),
        "the original still replays its recorded verdict"
    );
    assert_eq!(get(&e, b"k"), Some(b"1".to_vec()));
}

/// codeaudit round 1: the give-back repeats while the new last row's cursor still would not fit, so a page can give back two rows.
#[test]
fn a_page_gives_back_two_rows_when_the_next_last_cursor_would_not_fit_either() {
    use busbar_plugin_sdk::records::record_size;
    let row =
        |key: usize, value: usize| record_size(size_of::<wire::RowRec>() + key + value).unwrap();
    let done = record_size(size_of::<wire::ScanDone>()).unwrap();
    let long_key = vec![b'b'; 64];
    let second = 8 << 20;
    // Rows a, b (64-byte key), c fill the answer to its last byte, and d after them does not fit. Giving back c
    // frees too little for b's 64-byte cursor, so b goes back too, and a's short cursor fits.
    let first = (1..)
        .find(|v| done + row(1, *v) + row(64, second) + row(1, 1) == crate::engine::OUT_MAX)
        .expect("an exact fill exists");
    assert!(row(1, 1) < record_size(64).unwrap());
    let e = engine();
    for (seq, (key, len)) in [
        (b"a".to_vec(), first),
        (long_key, second),
        (b"c".to_vec(), 1),
        (b"d".to_vec(), 1),
    ]
    .into_iter()
    .enumerate()
    {
        let c = candidate(seq as u8, seq as u64 + 1, vec![put(&key, &vec![0x5A; len])]);
        assert_eq!(code(&e, &c, 100), wire::COMMIT_APPLIED);
    }
    let page = try_scan(&e, NS, b"", None, None, 10, u64::MAX).expect("a page, not a failure");
    assert_eq!(
        page.rows.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        vec![b"a".to_vec()],
        "b and c both went back"
    );
    assert_eq!(
        (page.continuation, page.next.as_deref()),
        (wire::SCAN_CONTINUE, Some(&b"a"[..]))
    );
}

#[path = "rc1_promises.rs"]
mod rc1_promises;
