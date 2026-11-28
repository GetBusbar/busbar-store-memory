// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Q24 exercises the adapter's row assembly without retaining a copy in Reply/Out.
//! The sdk's allocation watch (`ffi::test_watch`) scans every block freed while it is armed for the canary; the
//! canary is written only into guarded storage, so a block that still holds it when freed is an unwiped copy.
//! The positive control proves the watch sees one.

use super::*;
use busbar_plugin_sdk::ffi::test_watch::Watch;
use busbar_plugin_sdk::records::{Full, Nested, Pod, Reply, U32s};
use busbar_plugin_sdk::secure::SecureVec;
use std::cell::Cell;

#[global_allocator]
static WATCH: Watch = Watch::new();

const CANARY: &[u8] = b"busbar-q24-canary-0123456789abcd";
const PAYLOAD_LEN: usize = 128;
const OFFSET: usize = 32;

/// A value in guarded storage with the canary inside it.
fn payload() -> SecureVec {
    let mut value = SecureVec::zeroed(PAYLOAD_LEN);
    value.fill(b'P');
    value[OFFSET..OFFSET + CANARY.len()].copy_from_slice(CANARY);
    value
}

#[derive(Clone, Copy)]
enum Exit {
    Success,
    Full,
    Panic,
}

struct ScanWriter<'a> {
    metadata: Reply,
    exit: Exit,
    /// Counted outside the writer: the engine owns it, so a panic drops it.
    rows: &'a Cell<usize>,
}

impl Writer for ScanWriter<'_> {
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full> {
        self.metadata.put(tag, body)
    }
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        self.metadata.put_parts(tag, parts)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.metadata.put_pod_nested(tag, prefix, fill)
    }
    fn put_u32s(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.metadata.put_u32s(tag, fill)
    }
    fn put_pod<T: Pod>(&mut self, tag: u16, value: &T) -> Result<(), Full> {
        self.metadata.put_pod(tag, value)
    }
    fn put_pod_tail<T: Pod>(&mut self, tag: u16, value: &T, tail: &[u8]) -> Result<(), Full> {
        if tag != wire::tag::ROW {
            return self.metadata.put_pod_tail(tag, value, tail);
        }
        self.rows.set(self.rows.get() + 1);
        assert_eq!(tail.len(), 1 + PAYLOAD_LEN);
        assert_eq!(tail[0], b'k');
        std::hint::black_box(tail);
        match self.exit {
            Exit::Success => Ok(()),
            Exit::Full => Err(Full),
            Exit::Panic => panic!("writer panics after observing the row"),
        }
    }
    fn put_text(&mut self, tag: u16, text: &str) -> Result<(), Full> {
        self.metadata.put_text(tag, text)
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        self.metadata.put_pair(tag, name, value)
    }
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
        self.metadata.put_fact(key, value)
    }
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
        self.metadata.put_fact_text(key, value)
    }
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        self.metadata.put_metric(id, op, value, labels)
    }
    fn put_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.metadata.put_nested(tag, f)
    }
}

fn scan_wipes_on(exit: Exit) {
    let freed = WATCH.armed(CANARY, || {
        let payload = payload();
        let engine = Engine::new([1; 16], [2; 16], [3; 16], usize::MAX);
        engine
            .guard()
            .unwrap()
            .records
            .entry([4; 16])
            .or_default()
            .insert(b"k".to_vec(), held(payload.as_slice()).unwrap());
        let mut request = Reply::new();
        request
            .put_pod(
                wire::tag::SCAN_HEAD,
                &wire::ScanHead {
                    dataset: [1; 16],
                    namespace: [4; 16],
                    flags: 0,
                    max_rows: 1,
                    generation: 0,
                    max_bytes: u64::MAX,
                },
            )
            .unwrap();
        request.put(wire::tag::SCAN_PREFIX, b"").unwrap();
        let rows = Cell::new(0);
        let writer = |_: usize| ScanWriter {
            metadata: Reply::new(),
            exit,
            rows: &rows,
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            engine.scan(request.as_bytes(), writer).map(drop)
        }));
        match exit {
            Exit::Success => assert!(result.unwrap().is_ok()),
            Exit::Full => assert!(result.unwrap().is_err()),
            Exit::Panic => assert!(result.is_err()),
        }
        assert_eq!(rows.get(), 1, "the writer saw the assembled row");
    });
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "memory scan wipes its row scratch and retained value"
    );
}

#[test]
fn scan_scratch_wipes_after_success() {
    scan_wipes_on(Exit::Success);
}

#[test]
fn scan_scratch_wipes_after_full() {
    scan_wipes_on(Exit::Full);
}

#[test]
fn scan_scratch_wipes_after_writer_panic() {
    scan_wipes_on(Exit::Panic);
}

/// The control: a copy of the value that is not wiped is seen by the watch, so a zero above means wiped.
#[test]
fn the_watch_sees_an_unwiped_copy_of_a_retained_value() {
    let freed = WATCH.armed(CANARY, || {
        let unwiped = payload().as_slice().to_vec();
        drop(std::hint::black_box(unwiped));
    });
    assert!(freed.blocks_containing_canary > 0);
}
