// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Refuse immediately before the adapter's retained-value allocation. This proves the
//! caller's no-effect failure path, not an actual OS allocation denial.

use super::*;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
use std::cell::Cell;

thread_local! {
    static COPIES_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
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
fn retained_copy_refusal_leaves_records_slots_and_generations_unchanged() {
    // Two mutation values, then the generation value of the namespace mutated for the first time (the other
    // namespace's generation record exists and advances in place, with no value to copy).
    for fail_at in 0..3 {
        let engine = Engine::new(DATASET, [6; 16], [7; 16], usize::MAX);
        let seed = request(0, false);
        engine.commit_req(seed.as_bytes(), [8; 32], || 100).unwrap();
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
