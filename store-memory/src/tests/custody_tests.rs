// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Q24 exercises the adapter's row assembly without retaining a copy in Reply/Out.
//! Linux and the shipped allocator are required; both scanner controls must pass.

use super::*;
use busbar_plugin_abi::records::{Full, Nested, Pod, Reply, U32s};
use busbar_plugin_test::canary_scan::WipeProof;
use std::cell::Cell;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
        assert_eq!(tail.len(), 1 + busbar_plugin_test::canary_scan::PAYLOAD_LEN);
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
    let proof = WipeProof::new();
    {
        let payload = proof.payload();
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
    }
    proof.assert_absent("memory scan wipes its row scratch and retained value");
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

// S5 DIAGNOSTIC (temporary, reverted before the final fix): the old row path (memcpy into the value and
// through plumbing::write_row) under a panicking writer, cold and after a warm-up panic, each with and
// without LD_BIND_NOW, run as child processes so each is the first panic of its own process.
fn diag_old_path(warm: bool) {
    if std::env::var_os("S5DIAG").is_none() {
        return;
    }
    if warm {
        let _ = std::panic::catch_unwind(|| panic!("s5 warm-up panic"));
    }
    let proof = WipeProof::new();
    {
        let payload = proof.payload();
        let value = SecureVec::from(copy(payload.as_slice()).unwrap());
        let mut scratch = SecureVec::new();
        let rows = Cell::new(0);
        let mut w = ScanWriter {
            metadata: Reply::new(),
            exit: Exit::Panic,
            rows: &rows,
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            slot::write_row(&mut w, &mut scratch, b"k", value.as_slice()).is_ok()
        }));
        assert!(r.is_err());
        drop(w);
        drop(scratch);
        drop(value);
        drop(payload);
    }
    proof.assert_absent("s5diag old path");
}

fn diag_new_path(warm: bool) {
    if std::env::var_os("S5DIAG").is_none() {
        return;
    }
    if warm {
        let _ = std::panic::catch_unwind(|| panic!("s5 warm-up panic"));
    }
    scan_wipes_on(Exit::Panic);
}

#[test]
fn s5diag_old_cold() {
    diag_old_path(false);
}

#[test]
fn s5diag_old_warm() {
    diag_old_path(true);
}

#[test]
fn s5diag_new_cold() {
    diag_new_path(false);
}

#[test]
fn s5diag_zz_report() {
    use std::fmt::Write as _;
    let exe = std::env::current_exe().unwrap();
    let mut report = String::from("S5DIAG REPORT\n");
    let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    for line in cpu.lines().filter(|l| {
        l.starts_with("CPU part") || l.starts_with("Features") || l.starts_with("CPU implementer")
    }) {
        let _ = writeln!(report, "S5DIAG cpu {line}");
        if line.starts_with("CPU part") {
            break;
        }
    }
    let ver = std::process::Command::new("ldd").arg("--version").output();
    if let Ok(v) = ver {
        let _ = writeln!(
            report,
            "S5DIAG ldd {}",
            String::from_utf8_lossy(&v.stdout)
                .lines()
                .next()
                .unwrap_or("")
        );
    }
    for name in ["old_cold", "old_warm", "new_cold"] {
        for bind_now in [false, true] {
            let mut c = std::process::Command::new(&exe);
            let test = String::from("engine::custody_tests::s5diag_") + name;
            c.args(["--exact", test.as_str(), "--nocapture", "--test-threads=1"]);
            c.env("S5DIAG", "1");
            if bind_now {
                c.env("LD_BIND_NOW", "1");
            } else {
                c.env_remove("LD_BIND_NOW");
            }
            let o = c.output().unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            let out = String::from_utf8_lossy(&o.stdout);
            let detail = err
                .lines()
                .chain(out.lines())
                .find(|l| l.contains("canary") || l.contains("control") || l.contains("sentinel"))
                .unwrap_or("");
            let _ = writeln!(
                report,
                "S5DIAG {name} bind_now={bind_now} pass={} {detail}",
                o.status.success()
            );
        }
    }
    panic!("{report}");
}
