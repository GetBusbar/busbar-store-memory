// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;
const NS: [u8; 16] = [9; 16];
const WRITER: [u8; 16] = [2; 16];
fn address(key: &[u8]) -> Address {
    Address {
        namespace: NS,
        key: key.to_vec(),
    }
}
fn put(key: &[u8], value: &[u8]) -> Mutation<Own> {
    Mutation::Put {
        address: address(key),
        value: Secret::held(value.to_vec()),
    }
}
fn store() -> MemoryV4 {
    let s = MemoryV4::open(b"", &[], None).unwrap();
    s.state.lock().unwrap().now = Some(100);
    s
}
fn candidate(s: &MemoryV4, op: u128, mutations: Vec<Mutation<Own>>) -> Candidate<Own> {
    Candidate {
        id: AttemptId {
            dataset: s.info.dataset,
            writer_epoch: 1,
            writer: WRITER,
            execution_epoch: 1,
            operation: op.to_le_bytes(),
        },
        codec: CANDIDATE_VERSION,
        predicates: vec![],
        mutations,
        time: None,
        result: Secret::held(b"result".to_vec()),
    }
}
fn prepared(c: Candidate<Own>) -> PreparedCandidate<Own> {
    PreparedCandidate::new(c).unwrap()
}
fn initialization(s: &MemoryV4) -> Candidate<Own> {
    let root = Address {
        namespace: control::NAMESPACE.0,
        key: control::DATASET_KEY.to_vec(),
    };
    let writer = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    Candidate {
        id: AttemptId {
            dataset: s.info.dataset,
            writer_epoch: 1,
            writer: WRITER,
            execution_epoch: 1,
            operation: 1u128.to_le_bytes(),
        },
        codec: CANDIDATE_VERSION,
        predicates: vec![
            Predicate {
                address: root.clone(),
                expected: ExpectedValue::Absent,
            },
            Predicate {
                address: writer.clone(),
                expected: ExpectedValue::Absent,
            },
        ],
        mutations: vec![
            Mutation::Put {
                address: root,
                value: Secret::held(
                    control::Dataset {
                        id: s.info.dataset,
                        writer_epoch: 1,
                    }
                    .encode()
                    .unwrap()
                    .to_vec(),
                ),
            },
            Mutation::Put {
                address: writer,
                value: Secret::held(
                    control::Writer {
                        retired_through: 0,
                        admitted_through: 1,
                    }
                    .encode()
                    .unwrap()
                    .to_vec(),
                ),
            },
        ],
        time: None,
        result: Secret::held(vec![]),
    }
}
fn bootstrap(s: &MemoryV4) {
    assert!(matches!(
        s.commit_test(&prepared(initialization(s)))
            .unwrap()
            .decision,
        Decision::Applied(_)
    ));
}
fn get(s: &MemoryV4, key: &[u8]) -> Option<Vec<u8>> {
    match s
        .read_now(&Read {
            dataset: s.info.dataset,
            addresses: vec![address(key)],
            time: None,
        })
        .unwrap()
    {
        ReadResult::Values { values, .. } => {
            values[0].as_ref().map(|v| v.expose_own(&s.owner).clone())
        }
        _ => panic!(),
    }
}
fn scan(s: &MemoryV4) -> Scan {
    Scan {
        dataset: s.info.dataset,
        namespace: NamespaceId(NS),
        prefix: vec![],
        after: None,
        generation: None,
        allow_change: false,
        max_items: 2,
        max_bytes: 1024 * 1024,
    }
}
fn replace_writer(s: &MemoryV4, op: u128, next: control::Writer) {
    let at = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    let prior = s
        .guard()
        .unwrap()
        .get(at.namespace, &at.key)
        .unwrap()
        .expose_own(&s.owner)
        .clone();
    let mut c = candidate(
        s,
        op,
        vec![Mutation::Put {
            address: at.clone(),
            value: Secret::held(next.encode().unwrap().to_vec()),
        }],
    );
    c.predicates.push(Predicate {
        address: at,
        expected: ExpectedValue::Exact(Secret::held(prior)),
    });
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::Applied(_)
    ));
}
#[test]
fn effects_replay_original_observation_and_conflicting_body_and_epochs() {
    let s = store();
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"k", b"first")]));
    let first = s.commit_test(&p).unwrap();
    assert_eq!(first.observed_at.unix_seconds, 100);
    assert_eq!(get(&s, b"k"), Some(b"first".to_vec()));
    s.state.lock().unwrap().now = Some(300);
    let replay = s.commit_test(&p).unwrap();
    assert_eq!(replay.observed_at, first.observed_at);
    let Decision::Applied(result) = replay.decision else {
        panic!()
    };
    // Results are never echoed: a replayed Applied carries empty bytes (core a425d51fae).
    assert!(result.expose_own(&s.owner).is_empty());
    let conflict = prepared(candidate(&s, 2, vec![put(b"k", b"changed")]));
    assert!(matches!(
        s.commit_test(&conflict).unwrap().decision,
        Decision::OpIdConflict
    ));
    let mut c = candidate(&s, 2, vec![put(b"k", b"first")]);
    c.id.execution_epoch = 2;
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::OpIdConflict
    ));
    assert_eq!(get(&s, b"k"), Some(b"first".to_vec()));
}
#[test]
fn predicates_are_prestate_and_time_is_authoritative() {
    let s = store();
    bootstrap(&s);
    let mut c = candidate(&s, 2, vec![put(b"a", b"value"), put(b"b", b"value")]);
    c.predicates.push(Predicate {
        address: address(b"a"),
        expected: ExpectedValue::Exact(Secret::held(b"value".to_vec())),
    });
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::ConditionConflict
    ));
    assert_eq!(get(&s, b"b"), None);
    let mut c = candidate(&s, 3, vec![put(b"a", b"value")]);
    c.time = Some(TimeGuard {
        not_before: Some(90),
        before: Some(100),
    });
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::TimeGuardFailed {
            observed_at: ClockObservation {
                unix_seconds: 100,
                ..
            }
        }
    ));
    assert_eq!(get(&s, b"a"), None);
    assert!(matches!(
        s.read_now(&Read {
            dataset: s.info.dataset,
            addresses: vec![address(b"a")],
            time: Some(TimeGuard {
                not_before: Some(101),
                before: None
            })
        })
        .unwrap(),
        ReadResult::TimeGuardFailed { .. }
    ));
    let mut c = candidate(&s, 4, vec![put(b"a", b"value")]);
    c.time = Some(TimeGuard {
        not_before: Some(100),
        before: Some(101),
    });
    let p = prepared(c);
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    s.state.lock().unwrap().now = Some(1000);
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Applied(_)
    ));
}
#[test]
fn scan_orders_raw_bytes_with_exclusive_cursor_and_generation() {
    let s = store();
    bootstrap(&s);
    s.commit_test(&prepared(candidate(
        &s,
        2,
        vec![
            put(&[255], b"z"),
            put(&[0, 255], b"b"),
            put(&[0], b"a"),
            put(&[0, 1], b"c"),
        ],
    )))
    .unwrap();
    let mut r = scan(&s);
    r.prefix = vec![0];
    let p = s.scan_now(&r).unwrap();
    assert_eq!(p.generation, 1);
    assert_eq!(
        p.rows
            .iter()
            .map(|(a, _)| a.key.clone())
            .collect::<Vec<_>>(),
        vec![vec![0], vec![0, 1]]
    );
    assert_eq!(p.next, Some(vec![0, 1]));
    r.after = p.next;
    r.generation = Some(p.generation);
    let p = s.scan_now(&r).unwrap();
    assert_eq!(p.rows[0].0.key, vec![0, 255]);
    assert!(p.next.is_none());
    s.commit_test(&prepared(candidate(&s, 3, vec![put(&[0, 2], b"d")])))
        .unwrap();
    assert!(matches!(s.scan_now(&r), Err(Failure::StaleScan)));
    r.allow_change = true;
    let p = s.scan_now(&r).unwrap();
    assert_eq!(p.generation, 2);
    assert_eq!(p.rows.len(), 2);
    assert!(p.next.is_none());
    r.max_items = 0;
    assert!(matches!(s.scan_now(&r), Err(Failure::Refused)));
    r.max_items = 1;
    r.max_bytes = 0;
    assert!(matches!(s.scan_now(&r), Err(Failure::Refused)));
}
#[test]
fn atomic_ranges_select_exact_length_without_hidden_caps() {
    let s = store();
    bootstrap(&s);
    let payload = vec![7; 2048];
    let mut mutations = vec![];
    for n in 0..150u16 {
        let k = n.to_be_bytes();
        mutations.push(put(&k, &payload));
    }
    mutations.push(put(&[0], b"short"));
    mutations.push(put(&[0, 1, 2], b"long"));
    assert!(matches!(
        s.commit_test(&prepared(candidate(&s, 2, mutations)))
            .unwrap()
            .decision,
        Decision::Applied(_)
    ));
    assert_eq!(get(&s, &[0, 149]).unwrap().len(), 2048);
    let c = candidate(
        &s,
        3,
        vec![
            Mutation::DeleteRange {
                namespace: NamespaceId(NS),
                prefix: vec![0],
                exact_key_length: 2,
            },
            put(b"other", b"present"),
        ],
    );
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::Applied(_)
    ));
    for n in 0..150u16 {
        assert_eq!(get(&s, &n.to_be_bytes()), None);
    }
    assert_eq!(get(&s, &[0]), Some(b"short".to_vec()));
    assert_eq!(get(&s, &[0, 1, 2]), Some(b"long".to_vec()));
    assert_eq!(get(&s, b"other"), Some(b"present".to_vec()));
    assert_eq!(s.scan_now(&scan(&s)).unwrap().generation, 2);
}
#[test]
fn authority_never_grants_unknown_or_retired_execution_and_rows_replay() {
    let s = store();
    let unknown = prepared(candidate(&s, 2, vec![put(b"k", b"v")]));
    assert!(matches!(
        s.commit_test(&unknown).unwrap().decision,
        Decision::Fenced
    ));
    bootstrap(&s);
    // The FENCED send wrote nothing, so the same (slot, seq) now applies once.
    assert!(matches!(
        s.commit_test(&unknown).unwrap().decision,
        Decision::Applied(_)
    ));
    replace_writer(
        &s,
        3,
        control::Writer {
            retired_through: 0,
            admitted_through: 2,
        },
    );
    let mut future = candidate(&s, 4, vec![put(b"k", b"future")]);
    future.id.execution_epoch = 3;
    assert!(matches!(
        s.commit_test(&prepared(future)).unwrap().decision,
        Decision::Fenced
    ));
    replace_writer(
        &s,
        5,
        control::Writer {
            retired_through: 1,
            admitted_through: 2,
        },
    );
    // A partial epoch roll keeps the row: the slot row precedes fences and replays.
    assert!(matches!(
        s.commit_test(&unknown).unwrap().decision,
        Decision::Applied(_)
    ));
    assert_eq!(get(&s, b"k"), Some(b"v".to_vec()));
    let mut epoch2 = candidate(&s, 6, vec![put(b"k", b"new")]);
    epoch2.id.execution_epoch = 2;
    assert!(matches!(
        s.commit_test(&prepared(epoch2)).unwrap().decision,
        Decision::Applied(_)
    ));
}
#[test]
fn control_generation_and_overflow_are_refused_before_any_effect() {
    let s = store();
    bootstrap(&s);
    let mut c = candidate(&s, 2, vec![put(b"k", b"v")]);
    c.mutations.push(Mutation::Delete(Address {
        namespace: control::NAMESPACE.0,
        key: control::DATASET_KEY.to_vec(),
    }));
    assert!(matches!(s.commit_test(&prepared(c)), Err(Failure::Refused)));
    assert_eq!(get(&s, b"k"), None);
    let c = candidate(
        &s,
        3,
        vec![Mutation::Put {
            address: Address {
                namespace: control::GENERATION_NAMESPACE.0,
                key: NS.to_vec(),
            },
            value: Secret::held(7u64.to_le_bytes().to_vec()),
        }],
    );
    assert!(matches!(s.commit_test(&prepared(c)), Err(Failure::Refused)));
    s.guard()
        .unwrap()
        .records
        .entry(control::GENERATION_NAMESPACE.0)
        .or_default()
        .insert(NS.to_vec(), Secret::held(u64::MAX.to_le_bytes().to_vec()));
    assert!(matches!(
        s.commit_test(&prepared(candidate(&s, 4, vec![put(b"k", b"v")]))),
        Err(Failure::Refused)
    ));
    assert_eq!(get(&s, b"k"), None);
}
#[test]
fn fresh_requires_completely_empty_records_and_validates_native_settings() {
    assert!(MemoryV4::validate(br#"{"input_budget_bytes":1048576}"#).is_ok());
    assert!(MemoryV4::validate(br#"{"clock":5}"#).is_err());
    assert!(MemoryV4::validate(br#"{"input_budget_bytes":0}"#).is_err());
    let a = store();
    let b = store();
    assert_ne!(a.info.dataset, b.info.dataset);
    assert_ne!(a.info.clock_authority, b.info.clock_authority);
    assert_ne!(a.info.atomic_domain, b.info.atomic_domain);
    assert_eq!(a.info.durability, Durability::Ephemeral);
    a.guard()
        .unwrap()
        .records
        .entry(NS)
        .or_default()
        .insert(b"legacy".to_vec(), Secret::held(b"v".to_vec()));
    let root = Address {
        namespace: control::NAMESPACE.0,
        key: control::DATASET_KEY.to_vec(),
    };
    let mut c = candidate(
        &a,
        2,
        vec![Mutation::Put {
            address: root.clone(),
            value: Secret::held(
                control::Dataset {
                    id: a.info.dataset,
                    writer_epoch: 1,
                }
                .encode()
                .unwrap()
                .to_vec(),
            ),
        }],
    );
    c.predicates.push(Predicate {
        address: root,
        expected: ExpectedValue::Absent,
    });
    assert!(matches!(
        a.commit_test(&prepared(c)).unwrap().decision,
        Decision::Fenced
    ));
}

#[test]
fn initialization_cannot_regrant_legacy_partial_or_slot_row_only_datasets() {
    let s = store();
    s.guard()
        .unwrap()
        .records
        .entry(NS)
        .or_default()
        .insert(b"legacy".to_vec(), Secret::held(vec![1]));
    let init = prepared(initialization(&s));
    assert!(control::initialization(&init, s.info.dataset));
    assert!(matches!(
        s.commit_test(&init).unwrap().decision,
        Decision::Fenced
    ));
    s.guard().unwrap().records.clear();
    bootstrap(&s);
    s.commit_test(&prepared(candidate(&s, 50, vec![put(b"row", b"v")])))
        .unwrap();
    s.guard().unwrap().records.clear();
    let mut init = initialization(&s);
    init.id.operation = 100u128.to_le_bytes();
    assert!(matches!(
        s.commit_test(&prepared(init)).unwrap().decision,
        Decision::Fenced
    ));
}

#[test]
fn closing_a_writer_deletes_its_rows_and_a_late_copy_is_fenced() {
    let s = store();
    bootstrap(&s);
    let original = prepared(candidate(&s, 2, vec![put(b"a", b"v")]));
    s.commit_test(&original).unwrap();
    assert_eq!(
        s.guard().unwrap().slots[&WRITER]
            .iter()
            .filter(|r| r.seq != 0)
            .count(),
        1
    );
    replace_writer(
        &s,
        3,
        control::Writer {
            retired_through: 1,
            admitted_through: 1,
        },
    );
    assert!(!s.guard().unwrap().slots.contains_key(&WRITER));
    assert!(matches!(
        s.commit_test(&original).unwrap().decision,
        Decision::Fenced
    ));
    assert_eq!(get(&s, b"a"), Some(b"v".to_vec()));
}

#[test]
fn generation_records_are_readable_predicates_and_point_delete_is_atomic() {
    let s = store();
    bootstrap(&s);
    let at = Address {
        namespace: control::GENERATION_NAMESPACE.0,
        key: NS.to_vec(),
    };
    let mut c = candidate(&s, 2, vec![put(b"a", b"v"), put(b"b", b"w")]);
    c.predicates.push(Predicate {
        address: at.clone(),
        expected: ExpectedValue::Absent,
    });
    s.commit_test(&prepared(c)).unwrap();
    let r = s
        .read_now(&Read {
            dataset: s.info.dataset,
            addresses: vec![
                address(b"b"),
                at.clone(),
                address(b"missing"),
                address(b"a"),
            ],
            time: None,
        })
        .unwrap();
    let ReadResult::Values { values, .. } = r else {
        panic!()
    };
    assert_eq!(values[0].as_ref().unwrap().expose_own(&s.owner), b"w");
    assert_eq!(
        values[1].as_ref().unwrap().expose_own(&s.owner),
        &1u64.to_le_bytes()
    );
    assert!(values[2].is_none());
    assert_eq!(values[3].as_ref().unwrap().expose_own(&s.owner), b"v");
    let mut c = candidate(
        &s,
        3,
        vec![
            Mutation::Delete(address(b"a")),
            Mutation::Delete(address(b"b")),
        ],
    );
    c.predicates.push(Predicate {
        address: at,
        expected: ExpectedValue::Exact(Secret::held(1u64.to_le_bytes().to_vec())),
    });
    s.commit_test(&prepared(c)).unwrap();
    assert!(get(&s, b"a").is_none());
    assert!(get(&s, b"b").is_none());
    assert_eq!(s.scan_now(&scan(&s)).unwrap().generation, 2);
}

#[test]
fn primitive_trait_entrypoints_and_normal_door_are_live() {
    let s = store();
    let mut op = Op::detached();
    assert!(matches!(s.connect(&mut op), Step::Ready(Ok(()))));
    assert_eq!(Backend::info(&s), s.info);
    assert!(matches!(
        s.clock(&mut op, s.info.dataset),
        Step::Ready(Ok(ClockObservation {
            unix_seconds: 100,
            ..
        }))
    ));
    assert!(matches!(
        s.commit(
            &mut op,
            &prepared(initialization(&s)),
            CommitSlot::decode(SLOT_SELF_FENCED, 0).expect("self-fenced slot"),
        ),
        Step::Ready(Ok(Committed {
            decision: Decision::Applied(_),
            ..
        }))
    ));
    assert!(matches!(
        s.read(
            &mut op,
            &Read {
                dataset: s.info.dataset,
                addresses: vec![],
                time: None
            }
        ),
        Step::Ready(Ok(ReadResult::Values { .. }))
    ));
    assert!(matches!(s.scan(&mut op, &scan(&s)), Step::Ready(Ok(_))));
    assert_eq!(
        door().kind_abi(),
        busbar_contract::abi::store::v4::ABI_VERSION
    );
    assert_eq!(
        crate::door().kind_abi(),
        busbar_contract::abi::store::v4::ABI_VERSION
    );
    assert!(std::ptr::eq(door(), crate::door()));
}

#[test]
fn scan_byte_budget_never_returns_a_false_exhaustion_or_oversized_page() {
    let s = store();
    bootstrap(&s);
    s.commit_test(&prepared(candidate(
        &s,
        2,
        vec![put(b"a", b"12"), put(b"b", b"34")],
    )))
    .unwrap();
    let mut r = scan(&s);
    r.max_bytes = 3;
    let p = s.scan_now(&r).unwrap();
    assert_eq!(p.rows.len(), 1);
    assert_eq!(p.next, Some(b"a".to_vec()));
    r.after = p.next;
    r.generation = Some(p.generation);
    let p = s.scan_now(&r).unwrap();
    assert_eq!(p.rows[0].0.key, b"b");
    assert!(p.next.is_none());
    r.after = None;
    r.max_bytes = 2;
    assert!(matches!(s.scan_now(&r), Err(Failure::Refused)));
    s.guard()
        .unwrap()
        .records
        .entry(control::GENERATION_NAMESPACE.0)
        .or_default()
        .insert(NS.to_vec(), Secret::held(0u64.to_le_bytes().to_vec()));
    assert!(matches!(s.scan_now(&scan(&s)), Err(Failure::Corrupt)));
}

#[test]
fn control_puts_require_known_key_exact_predicate_and_monotonic_successor() {
    let s = store();
    bootstrap(&s);
    let at = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    let initial = control::Writer {
        retired_through: 0,
        admitted_through: 1,
    }
    .encode()
    .unwrap();
    let mut c = candidate(
        &s,
        2,
        vec![Mutation::Put {
            address: at.clone(),
            value: Secret::held(initial.to_vec()),
        }],
    );
    assert!(matches!(s.commit_test(&prepared(c)), Err(Failure::Refused)));
    c = candidate(
        &s,
        3,
        vec![Mutation::Put {
            address: Address {
                namespace: control::NAMESPACE.0,
                key: b"unknown".to_vec(),
            },
            value: Secret::held(initial.to_vec()),
        }],
    );
    c.predicates.push(Predicate {
        address: Address {
            namespace: control::NAMESPACE.0,
            key: b"unknown".to_vec(),
        },
        expected: ExpectedValue::Absent,
    });
    assert!(matches!(s.commit_test(&prepared(c)), Err(Failure::Refused)));
    replace_writer(
        &s,
        4,
        control::Writer {
            retired_through: 0,
            admitted_through: 2,
        },
    );
    let mut c = candidate(
        &s,
        5,
        vec![
            Mutation::Put {
                address: at.clone(),
                value: Secret::held(initial.to_vec()),
            },
            put(b"unapplied", b"v"),
        ],
    );
    c.predicates.push(Predicate {
        address: at,
        expected: ExpectedValue::Exact(Secret::held(
            control::Writer {
                retired_through: 0,
                admitted_through: 2,
            }
            .encode()
            .unwrap()
            .to_vec(),
        )),
    });
    assert!(matches!(s.commit_test(&prepared(c)), Err(Failure::Refused)));
    assert!(get(&s, b"unapplied").is_none());
    let c = candidate(
        &s,
        6,
        vec![Mutation::DeleteRange {
            namespace: control::NAMESPACE,
            prefix: vec![],
            exact_key_length: 17,
        }],
    );
    assert!(matches!(s.commit_test(&prepared(c)), Err(Failure::Refused)));
}

#[test]
fn present_corrupt_authority_is_distinct_from_missing_or_closed_authority() {
    let s = store();
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"a", b"v")]));
    let corrupt = |key: &[u8], value: Vec<u8>| {
        s.guard()
            .unwrap()
            .records
            .get_mut(&control::NAMESPACE.0)
            .unwrap()
            .insert(key.to_vec(), Secret::held(value));
    };
    corrupt(control::DATASET_KEY, b"broken".to_vec());
    assert!(matches!(s.commit_test(&p), Err(Failure::Corrupt)));
    corrupt(
        control::DATASET_KEY,
        control::Dataset {
            id: DatasetId([8; 16]),
            writer_epoch: 1,
        }
        .encode()
        .unwrap()
        .to_vec(),
    );
    assert!(matches!(s.commit_test(&p), Err(Failure::Corrupt)));
    corrupt(
        control::DATASET_KEY,
        control::Dataset {
            id: s.info.dataset,
            writer_epoch: 1,
        }
        .encode()
        .unwrap()
        .to_vec(),
    );
    corrupt(&control::writer_key(WRITER), b"broken".to_vec());
    assert!(matches!(s.commit_test(&p), Err(Failure::Corrupt)));
    s.guard()
        .unwrap()
        .records
        .get_mut(&control::NAMESPACE.0)
        .unwrap()
        .remove(control::writer_key(WRITER).as_slice());
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Fenced
    ));
    assert!(get(&s, b"a").is_none());
}

#[test]
fn time_precedes_predicate_and_stale_control_predicate_precedes_effect_validation() {
    let s = store();
    bootstrap(&s);
    let mut c = candidate(&s, 2, vec![put(b"a", b"v")]);
    c.predicates.push(Predicate {
        address: address(b"missing"),
        expected: ExpectedValue::Exact(Secret::held(b"v".to_vec())),
    });
    c.time = Some(TimeGuard {
        not_before: None,
        before: Some(100),
    });
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::TimeGuardFailed { .. }
    ));
    let at = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    let old = control::Writer {
        retired_through: 0,
        admitted_through: 1,
    }
    .encode()
    .unwrap();
    replace_writer(
        &s,
        3,
        control::Writer {
            retired_through: 0,
            admitted_through: 2,
        },
    );
    let mut c = candidate(
        &s,
        4,
        vec![
            Mutation::Put {
                address: at.clone(),
                value: Secret::held(old.to_vec()),
            },
            put(b"a", b"v"),
        ],
    );
    c.predicates.push(Predicate {
        address: at,
        expected: ExpectedValue::Exact(Secret::held(old.to_vec())),
    });
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::ConditionConflict
    ));
    assert!(get(&s, b"a").is_none());
}

#[test]
fn lifecycle_inspection_reads_actual_state_and_never_calls_nonempty_empty() {
    let store = store();
    assert_eq!(store.inspect_now().unwrap(), InspectedState::Empty);
    bootstrap(&store);
    assert_eq!(store.inspect_now().unwrap(), InspectedState::Current);
    store
        .guard()
        .unwrap()
        .records
        .get_mut(&control::NAMESPACE.0)
        .unwrap()
        .insert(control::DATASET_KEY.to_vec(), Secret::held(vec![0]));
    assert_eq!(store.inspect_now(), Err(Failure::Corrupt));
    store
        .guard()
        .unwrap()
        .records
        .get_mut(&control::NAMESPACE.0)
        .unwrap()
        .remove(control::DATASET_KEY);
    assert_eq!(store.inspect_now(), Err(Failure::Refused));
    let fresh = MemoryV4::open(b"", &[], None).unwrap();
    assert_eq!(fresh.inspect_now().unwrap(), InspectedState::Empty);
    assert_ne!(fresh.info.dataset, store.info.dataset);
    let request = lifecycle::Request::Inspect {
        bounds: lifecycle::Bounds {
            items: 1,
            bytes: 4096,
        },
    };
    assert!(matches!(
        fresh.bootstrap_now(&request).unwrap(),
        lifecycle::Response::Inspected(lifecycle::Inspection {
            state: lifecycle::InspectionState::Empty,
            source: None,
            ..
        })
    ));
    assert!(fresh
        .connect_binding(Some(&lifecycle::OpenBinding::Empty))
        .is_ok());
    let held = fresh.guard().unwrap();
    assert!(matches!(
        fresh.bootstrap_now(&request),
        Err(lifecycle::Error::Busy)
    ));
    drop(held);
    let unsupported = lifecycle::Request::Target {
        upgrade: lifecycle::UpgradeRef {
            id: [1; 16],
            authority: Secret::held(vec![1]),
        },
    };
    assert!(matches!(
        fresh.bootstrap_now(&unsupported),
        Err(lifecycle::Error::MissingCapability)
    ));
    bootstrap(&fresh);
    fresh
        .guard()
        .unwrap()
        .records
        .entry(lifecycle::ADMISSION_NAMESPACE)
        .or_default()
        .insert(
            lifecycle::ADMISSION_KEY.to_vec(),
            Secret::held(vec![0, 255, 128]),
        );
    let lifecycle::Response::Inspected(current) = fresh.bootstrap_now(&request).unwrap() else {
        panic!("inspection")
    };
    assert_eq!(current.state, lifecycle::InspectionState::Current);
    assert_eq!(current.source.as_ref().unwrap().dataset, fresh.info.dataset);
    assert_eq!(
        current
            .admission_marker
            .as_ref()
            .unwrap()
            .expose_own(&fresh.owner),
        &[0, 255, 128]
    );
    assert_eq!(
        current.capabilities,
        vec![lifecycle::NativeCapability::CurrentOpen]
    );
    let binding = lifecycle::OpenBinding::Current {
        source: current.source.unwrap(),
        admission_marker_digest: archive::digest(
            current.admission_marker.unwrap().expose_own(&fresh.owner),
        ),
    };
    assert!(fresh.connect_binding(Some(&binding)).is_ok());
    assert!(fresh
        .connect_binding(Some(&lifecycle::OpenBinding::Empty))
        .is_err());
    fresh
        .guard()
        .unwrap()
        .records
        .get_mut(&lifecycle::ADMISSION_NAMESPACE)
        .unwrap()
        .insert(lifecycle::ADMISSION_KEY.to_vec(), Secret::held(vec![9]));
    assert!(fresh.connect_binding(Some(&binding)).is_err());
}

/// WASTE-STORES W16 (test 10): a page holds O(page) entries, not O(namespace). The plugin forbids
/// unsafe code, so instead of a counting allocator the scan reports the most entries it held.
#[test]
fn scan_page_holds_entries_bounded_by_the_page_not_the_namespace() {
    let page = |n: u32| {
        let s = store();
        bootstrap(&s);
        {
            let mut state = s.state.lock().unwrap();
            let records = state.records.entry(NS).or_default();
            for i in 0..n {
                records.insert(i.to_be_bytes().to_vec(), Secret::held(b"v".to_vec()));
            }
        }
        let mut r = scan(&s);
        r.max_items = 100;
        let out = s.scan_now(&r).unwrap();
        assert_eq!(out.rows.len(), 100);
        assert_eq!(out.rows[0].0.key, 0u32.to_be_bytes().to_vec());
        assert_eq!(out.rows[99].0.key, 99u32.to_be_bytes().to_vec());
        assert_eq!(out.next, Some(99u32.to_be_bytes().to_vec()));
        SCAN_HELD.with(std::cell::Cell::get)
    };
    let small = page(10_000);
    let large = page(100_000);
    assert!(
        small <= 101 && large <= 101,
        "a 100-row page held {small} entries over 10k keys and {large} over 100k keys"
    );
}

#[test]
fn bounded_page_selection_matches_a_full_sort_on_every_page() {
    let s = store();
    bootstrap(&s);
    // Insert in an order unrelated to key order so the table order is arbitrary.
    let keys: Vec<Vec<u8>> = (0..97u16)
        .map(|n| (n.wrapping_mul(37) % 97).to_be_bytes().to_vec())
        .collect();
    let mutations = keys.iter().map(|k| put(k, &k[..])).collect();
    s.commit_test(&prepared(candidate(&s, 2, mutations)))
        .unwrap();
    let mut expected = keys.clone();
    expected.sort();
    for max_items in [1, 2, 5, 96, 97, 98, usize::MAX] {
        let mut r = scan(&s);
        r.max_items = max_items;
        let mut seen = vec![];
        loop {
            let p = s.scan_now(&r).unwrap();
            assert!(!p.rows.is_empty() && p.rows.len() <= max_items);
            seen.extend(p.rows.iter().map(|(a, _)| a.key.clone()));
            match p.next {
                Some(next) => {
                    assert_eq!(Some(&next), seen.last());
                    r.after = Some(next);
                    r.generation = Some(p.generation);
                }
                None => break,
            }
        }
        assert_eq!(seen, expected, "max_items {max_items}");
    }
    // The byte budget still ends a page at the first row that does not fit.
    let mut r = scan(&s);
    r.max_items = 10;
    r.max_bytes = 4 * 3;
    let p = s.scan_now(&r).unwrap();
    assert_eq!(p.rows.len(), 3);
    assert_eq!(p.next, Some(expected[2].clone()));
}

#[test]
fn overwrites_with_and_without_removals_publish_every_put() {
    let s = store();
    bootstrap(&s);
    s.commit_test(&prepared(candidate(
        &s,
        2,
        vec![put(b"a", b"1"), put(b"b", b"1"), put(b"c", b"1")],
    )))
    .unwrap();
    // Overwrites of present keys with no removal reuse the table's keys.
    s.commit_test(&prepared(candidate(
        &s,
        3,
        vec![put(b"a", b"2"), put(b"new", b"n")],
    )))
    .unwrap();
    assert_eq!(get(&s, b"a"), Some(b"2".to_vec()));
    assert_eq!(get(&s, b"new"), Some(b"n".to_vec()));
    // With a removal in the candidate, overwrites of present keys still publish.
    s.commit_test(&prepared(candidate(
        &s,
        4,
        vec![
            Mutation::Delete(address(b"c")),
            put(b"b", b"again"),
            put(b"a", b"kept"),
        ],
    )))
    .unwrap();
    assert_eq!(get(&s, b"b"), Some(b"again".to_vec()));
    assert_eq!(get(&s, b"a"), Some(b"kept".to_vec()));
    assert_eq!(get(&s, b"c"), None);
    assert_eq!(get(&s, b"new"), Some(b"n".to_vec()));
    assert_eq!(s.scan_now(&scan(&s)).unwrap().generation, 3);
}

impl MemoryV4 {
    /// Test-only commit: each operation keys its own slot (seq 1), so a resend of the
    /// same op replays and another body at that op is OPID_CONFLICT; a candidate that
    /// proves itself single-shot travels self-fenced.
    fn commit_test(&self, p: &PreparedCandidate<Own>) -> Result<Committed<Own>, Failure> {
        let slot = if SelfFenced::check(p).is_ok() {
            CommitSlot::decode(SLOT_SELF_FENCED, 0)
        } else {
            let op = p.candidate().id.operation;
            CommitSlot::decode(u32::from(u16::from_le_bytes([op[0], op[1]])), 1)
        };
        self.commit_now(p, slot.expect("valid test slot"))
    }
}

/// The SDK conformance subject: the real commit rule behind a host-side adapter.
mod conformance {
    use super::*;
    use busbar_contract::abi::sdk::store::v4::conformance as cases;
    use busbar_contract::plugin::TestKernelSeal;
    use std::sync::Arc;

    pub(super) struct Subject(pub(super) MemoryV4);

    fn own(value: &Secret<Vec<u8>>) -> Secret<Vec<u8>, Own> {
        Secret::held(value.expose(&TestKernelSeal).clone())
    }
    fn kernel(value: &Secret<Vec<u8>, Own>, owner: &Own) -> Secret<Vec<u8>> {
        Secret::new(value.expose_own(owner).clone())
    }
    fn candidate(host: &PreparedCandidate) -> PreparedCandidate<Own> {
        let c = host.candidate();
        PreparedCandidate::new(Candidate {
            id: c.id,
            codec: c.codec,
            predicates: c
                .predicates
                .iter()
                .map(|p| Predicate {
                    address: p.address.clone(),
                    expected: match &p.expected {
                        ExpectedValue::Absent => ExpectedValue::Absent,
                        ExpectedValue::Exact(v) => ExpectedValue::Exact(own(v)),
                    },
                })
                .collect(),
            mutations: c
                .mutations
                .iter()
                .map(|m| match m {
                    Mutation::Put { address, value } => Mutation::Put {
                        address: address.clone(),
                        value: own(value),
                    },
                    Mutation::Delete(a) => Mutation::Delete(a.clone()),
                    Mutation::DeleteRange {
                        namespace,
                        prefix,
                        exact_key_length,
                    } => Mutation::DeleteRange {
                        namespace: *namespace,
                        prefix: prefix.clone(),
                        exact_key_length: *exact_key_length,
                    },
                })
                .collect(),
            time: c.time,
            result: own(&c.result),
        })
        .unwrap()
    }

    impl PersistenceBackend for Subject {
        fn info(&self) -> BackendInfo {
            self.0.info
        }
        fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
            let answer = self.0.read_now(&request).map(|result| match result {
                ReadResult::Values {
                    observed_at,
                    values,
                } => ReadResult::Values {
                    observed_at,
                    values: values
                        .iter()
                        .map(|v| v.as_ref().map(|v| kernel(v, &self.0.owner)))
                        .collect(),
                },
                ReadResult::TimeGuardFailed { observed_at } => {
                    ReadResult::TimeGuardFailed { observed_at }
                }
            });
            Box::pin(async move { answer })
        }
        fn scan(&self, _: Arc<Scan>) -> Call<'_, Page> {
            Box::pin(async { Err(Failure::Unavailable) })
        }
        fn commit(&self, host: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
            let (slot, seq) = key.wire();
            let answer = CommitSlot::decode(slot, seq)
                .ok_or(Failure::Refused)
                .and_then(|slot| self.0.commit_now(&candidate(&host), slot))
                .map(|committed| match committed.decision {
                    Decision::Applied(_) => Decision::Applied(Secret::new(Vec::new())),
                    Decision::ConditionConflict => Decision::ConditionConflict,
                    Decision::TimeGuardFailed { observed_at } => {
                        Decision::TimeGuardFailed { observed_at }
                    }
                    Decision::OpIdConflict => Decision::OpIdConflict,
                    Decision::Fenced => Decision::Fenced,
                    Decision::Stale => Decision::Stale,
                });
            Box::pin(async move { answer })
        }
        fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
            let answer = self.0.guard().and_then(|s| self.0.observation(&s));
            Box::pin(async move { answer })
        }
    }

    impl cases::Subject for Subject {
        fn backend(&self) -> &dyn PersistenceBackend {
            self
        }
        fn slot_rows(&self, writer: [u8; 16]) -> usize {
            self.0
                .guard()
                .unwrap()
                .slots
                .get(&writer)
                .map_or(0, |rows| rows.iter().filter(|row| row.seq != 0).count())
        }
        fn jump_clock(&self, seconds: u64) -> bool {
            let mut state = self.0.guard().unwrap();
            state.now = Some(state.now.unwrap_or(100) + seconds);
            true
        }
    }

    fn subject() -> Subject {
        Subject(store())
    }
    fn run(future: impl std::future::Future<Output = ()>) {
        futures::executor::block_on(future);
    }

    #[test]
    fn detached_original_after_reuse() {
        run(cases::detached_original_after_reuse(&subject()));
    }
    #[test]
    fn initialize_lost_reply() {
        run(cases::initialize_lost_reply(&subject()));
    }
    #[test]
    fn initialize_race_lost_reply() {
        run(cases::initialize_race_lost_reply(&subject()));
    }
    #[test]
    fn register_race() {
        run(cases::register_race(&subject()));
    }
    #[test]
    fn duplicate_and_conflict_replay() {
        run(cases::duplicate_and_conflict_replay(&subject()));
    }
    #[test]
    fn zombie_fenced_in_doubt() {
        run(cases::zombie_fenced_in_doubt(&subject()));
    }
    #[test]
    fn clean_exit_and_crash() {
        run(cases::clean_exit_and_crash(&subject()));
    }
    /// 8.10: 1M commits and a +48 h clock jump leave at most peak rows, and the
    /// memory store's retained state is flat (no per-commit growth).
    #[test]
    fn no_growth() {
        let subject = subject();
        run(async {
            assert!(cases::no_growth(&subject, cases::NO_GROWTH_COMMITS, 64).await);
        });
        let state = subject.0.guard().unwrap();
        assert_eq!(state.slots.len(), 1);
        assert!(state
            .slots
            .values()
            .all(|rows| rows.len() <= 64 && rows.capacity() <= 64));
    }
}

/// 8.12: the build refuses a receipt-era (physical_version 1) dataset.
#[test]
fn physical_version_is_two_and_one_is_refused() {
    let mut s = store();
    assert_eq!(s.info.physical_version, 2);
    bootstrap(&s);
    s.info.physical_version = 1;
    assert_eq!(s.inspect_now(), Err(Failure::Corrupt));
}
