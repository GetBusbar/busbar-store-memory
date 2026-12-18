// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Refuse immediately before a retained-value or slot allocation. This proves the
//! caller's no-effect failure path, not an actual OS allocation denial.

use super::*;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
use std::cell::Cell;

thread_local! {
    static COPIES_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    static REFUSE_SLOTS: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn reserve_slots() -> Result<(), Fail> {
    if REFUSE_SLOTS.take() {
        return Err(limit());
    }
    Ok(())
}

struct Refusal(Option<usize>);

impl Refusal {
    fn after(copies: usize) -> Self {
        Self(COPIES_LEFT.with(|left| left.replace(Some(copies))))
    }
}

impl Drop for Refusal {
    fn drop(&mut self) {
        COPIES_LEFT.with(|left| left.set(self.0));
    }
}

pub(super) fn reserve_value() -> Result<(), Fail> {
    COPIES_LEFT.with(|left| match left.get() {
        None => Ok(()),
        Some(0) => {
            left.set(None);
            Err(limit())
        }
        Some(n) => {
            left.set(Some(n - 1));
            Ok(())
        }
    })
}

const DATASET: [u8; 16] = [1; 16];
const WRITER: [u8; 16] = [2; 16];
const FIRST: [u8; 16] = [3; 16];
const SECOND: [u8; 16] = [4; 16];

fn request(slot: u32, replacements: bool) -> Reply {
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
                slot,
                seq: 1,
                guard: wire::TimeGuard {
                    flags: 0,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
            },
        )
        .unwrap();
    let values: &[([u8; 16], &[u8])] = if replacements {
        &[(FIRST, b"replacement"), (SECOND, b"added")]
    } else {
        &[(FIRST, b"original")]
    };
    for (namespace, value) in values {
        let mut tail = b"key".to_vec();
        tail.extend_from_slice(value);
        request
            .put_pod_tail(
                wire::tag::MUTATION,
                &wire::MutationRec {
                    namespace: *namespace,
                    tag: wire::MUTATION_PUT,
                    key_len: 3,
                    exact_length: 0,
                },
                &tail,
            )
            .unwrap();
    }
    request.put(wire::tag::RESULT, b"result").unwrap();
    request
}

#[test]
fn a_failed_first_slot_reservation_leaves_no_writer_or_mutation() {
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    let req = request(3, false);
    REFUSE_SLOTS.set(true);
    let fail = engine
        .commit_req(req.as_bytes(), [8; 32], || 100)
        .unwrap_err();
    assert_eq!(fail.code(), failed::F_LIMIT);
    {
        let state = engine.guard().unwrap();
        assert!(!state.slots.contains_key(&WRITER));
        assert!(state.records.is_empty());
        assert_eq!(state.metadata_generation, 0);
    }
    let retry = engine.commit_req(req.as_bytes(), [8; 32], || 101).unwrap();
    assert_eq!((retry.code, retry.observed_at), (wire::COMMIT_APPLIED, 101));
    assert_eq!(engine.guard().unwrap().slot_row(WRITER, 3).unwrap().seq, 1);
}

#[test]
fn retained_copy_refusal_leaves_records_slots_and_generations_unchanged() {
    // Two mutation values, then the generation value of the namespace mutated for the first time (the other
    // namespace's generation record exists and advances in place, with no value to copy).
    for fail_at in 0..3 {
        let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
        let seed = request(0, false);
        engine.commit_req(seed.as_bytes(), [8; 32], || 100).unwrap();
        let warmed = hotpath_tests::capacities(&engine);
        assert!(warmed.0 > 0 && warmed.1 > 0 && warmed.2 > 0);
        let previous = *engine.guard().unwrap().slot_row(WRITER, 0).unwrap();
        let update = request(1, true);
        let failure = {
            let _refusal = Refusal::after(fail_at);
            engine.commit_req(update.as_bytes(), [9; 32], || 101)
        };
        assert_eq!(
            failure.err().map(|fail| fail.code()),
            Some(failed::F_LIMIT),
            "refused, so no COMMITTED verdict"
        );
        {
            let state = engine.guard().unwrap();
            assert_eq!(state.scratch.put_counts.capacity(), 0);
            assert_eq!(state.scratch.puts.capacity(), 0);
            assert_eq!(state.scratch.first.capacity(), 0);
            assert_eq!(state.get(FIRST, b"key"), Some(b"original".as_slice()));
            assert_eq!(state.get(SECOND, b"key"), None);
            assert_eq!(state.generation(FIRST).unwrap(), 1);
            assert_eq!(state.generation(SECOND).unwrap(), 0);
            assert!(state.slot_row(WRITER, 1).is_none());
            let retained = state.slot_row(WRITER, 0).unwrap();
            assert_eq!(retained.seq, previous.seq);
            assert_eq!(retained.fp, previous.fp);
            assert_eq!(retained.observed, previous.observed);
            assert_eq!(retained.verdict, previous.verdict);
        }
        engine
            .commit_req(update.as_bytes(), [9; 32], || 102)
            .unwrap();
        let state = engine.guard().unwrap();
        assert!(state.scratch.put_counts.capacity() > 0);
        assert!(state.scratch.puts.capacity() > 0);
        assert!(state.scratch.first.capacity() > 0);
        assert_eq!(state.get(FIRST, b"key"), Some(b"replacement".as_slice()));
        assert_eq!(state.get(SECOND, b"key"), Some(b"added".as_slice()));
        assert_eq!(state.generation(FIRST).unwrap(), 2);
        assert_eq!(state.generation(SECOND).unwrap(), 1);
        assert_eq!(state.slot_row(WRITER, 1).unwrap().observed, 102);
    }
}

#[test]
fn copy_refusal_scope_restores_after_unwind() {
    let result = std::panic::catch_unwind(|| {
        let _refusal = Refusal::after(0);
        panic!("leave the copy-refusal scope");
    });
    assert!(result.is_err());
    assert!(reserve_value().is_ok());
}

#[test]
fn a_delete_elsewhere_does_not_reserve_space_for_an_overwrite() {
    use hotpath_tests::{commit, delete, put};
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    let mut slot = 0u32;
    let full = loop {
        let key = slot.to_le_bytes();
        assert_eq!(
            commit(&engine, slot, &[put(FIRST, &key, b"v")]),
            wire::COMMIT_APPLIED
        );
        slot += 1;
        let state = engine.guard().unwrap();
        let table = &state.records[&FIRST];
        if table.len() == table.capacity() {
            break table.capacity();
        }
    };
    let key = 0u32.to_le_bytes();
    assert_eq!(
        commit(
            &engine,
            slot,
            &[delete(SECOND, &key), put(FIRST, &key, b"new")]
        ),
        wire::COMMIT_APPLIED
    );
    let state = engine.guard().unwrap();
    assert_eq!(state.get(FIRST, &key), Some(b"new".as_slice()));
    assert_eq!(state.records[&FIRST].capacity(), full);
}

#[test]
fn an_overwrite_stages_no_key_copy_and_a_put_after_a_delete_brings_its_own() {
    use hotpath_tests::{commit, delete, put};
    let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
    let applied = wire::COMMIT_APPLIED;
    assert_eq!(
        commit(
            &engine,
            0,
            &[put(FIRST, b"k", b"one"), put(FIRST, b"j", b"jay")]
        ),
        applied
    );
    {
        let state = engine.guard().unwrap();
        // The table owns `k`: a PUT over it stages no key, unless a delete came before it in its commit.
        assert_eq!(owned_key(&state, FIRST, b"k", false).unwrap(), None);
        assert_eq!(
            owned_key(&state, FIRST, b"k", true).unwrap().as_deref(),
            Some(b"k".as_slice())
        );
        assert_eq!(
            owned_key(&state, FIRST, b"new", false).unwrap().as_deref(),
            Some(b"new".as_slice())
        );
        assert_eq!(
            owned_key(&state, SECOND, b"k", false).unwrap().as_deref(),
            Some(b"k".as_slice())
        );
    }
    let get = |key: &[u8]| engine.guard().unwrap().get(FIRST, key).map(<[u8]>::to_vec);
    // An overwrite replaces the value in place.
    assert_eq!(commit(&engine, 1, &[put(FIRST, b"k", b"two")]), applied);
    assert_eq!(get(b"k").as_deref(), Some(b"two".as_slice()));
    // A delete, then a PUT of the same key, in one commit.
    assert_eq!(
        commit(
            &engine,
            2,
            &[delete(FIRST, b"k"), put(FIRST, b"k", b"three")]
        ),
        applied
    );
    assert_eq!(get(b"k").as_deref(), Some(b"three".as_slice()));
    // An overwrite, a delete and a PUT again of one key, in one commit.
    assert_eq!(
        commit(
            &engine,
            3,
            &[
                put(FIRST, b"j", b"x"),
                delete(FIRST, b"j"),
                put(FIRST, b"j", b"y")
            ]
        ),
        applied
    );
    assert_eq!(get(b"j").as_deref(), Some(b"y".as_slice()));
    // A range delete of every one-byte key, then a PUT of one of them.
    assert_eq!(
        commit(
            &engine,
            4,
            &[
                (
                    FIRST,
                    wire::MUTATION_DELETE_RANGE,
                    b"".as_slice(),
                    b"".as_slice(),
                    1
                ),
                put(FIRST, b"j", b"z")
            ]
        ),
        applied
    );
    assert_eq!(get(b"k"), None);
    assert_eq!(get(b"j").as_deref(), Some(b"z".as_slice()));
    assert_eq!(engine.guard().unwrap().generation(FIRST).unwrap(), 5);
}
