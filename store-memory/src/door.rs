// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the memory store on the typed store kind (`busbar_plugin_sdk::typed::store::Store`, IF §8.1). Every
//! method hands the borrowed request, the host's clock and (for `commit`) the candidate's fingerprint to the
//! [`Engine`], which answers into the SDK's sinks. The store never NEEDs: its operations touch only process memory,
//! so each chain ends in its first poll and runs inline.

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::typed::store::{
    ClockRec, CommitReq, Committed, InfoRec, ReadReq, Rows, ScanReq, Store, Values,
};
use busbar_plugin_sdk::typed::{failed, Ctx, Describe, Endpoints, Fail, Full, Plugin, Settled};

use crate::engine::Engine;
use crate::migrate;

/// The JSON Schema of the settings bag. It covers every shape `open` accepts (round 31): the current one
/// (`input_budget_bytes`) and a 1.5.x bag, whose other keys the store drops and states back through CONFIG.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// One instance: a fresh dataset, never persisted.
pub struct MemoryStore {
    engine: Engine,
    /// The canonical bag `open` converted an older one to; `settled` states it back to core.
    canonical: Option<Vec<u8>>,
}

/// 16 random bytes that are not all zero (a zero identity reads as absent).
fn identity(cx: Ctx<'_>) -> Result<[u8; 16], Fail> {
    nonzero(|| Ok(cx.services().random::<16>()?))
}

/// How many draws [`nonzero`] takes before it gives up: a working source repeats an all-zero draw with
/// probability 2^-128 per draw, so only a broken one reaches this.
const IDENTITY_DRAWS: usize = 4;

/// The first draw that is not all zero. A source that keeps answering zeros fails the open instead of
/// spinning in it forever.
fn nonzero(mut draw: impl FnMut() -> Result<[u8; 16], Fail>) -> Result<[u8; 16], Fail> {
    for _ in 0..IDENTITY_DRAWS {
        let id = draw()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
    Err(Fail::failed_because(
        failed::F_INTERNAL,
        "the host's random source answered only zeros",
    ))
}

impl Plugin for MemoryStore {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let settled = migrate::settle(settings)?;
        migrate::budget_floor(settled.budget)?;
        for line in &settled.removed {
            cx.services().log(level::WARN, line);
        }
        let engine = Engine::new(identity(cx)?, identity(cx)?, identity(cx)?, settled.budget);
        Ok(MemoryStore {
            engine,
            canonical: settled.canonical,
        })
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => out.config(bag),
            None => Ok(()),
        }
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: the store dials nothing. k1: the same settle and floor `open` runs, so `--validate` refuses
        // what `open` refuses.
        let settled = migrate::settle(settings)?;
        migrate::budget_floor(settled.budget)
    }

    fn describe(d: &mut Describe<'_>) {
        // `max_out` is also the per-instance commit bound core sizes a commit by (12b; >= 256 KiB).
        d.max_out(crate::engine::OUT_MAX as u64);
    }
}

impl Store for MemoryStore {
    /// What this store holds is lost when the process ends, and `info` answers DUR_EPHEMERAL.
    const EPHEMERAL: bool = true;
    /// M17: `Engine::commit` runs under the one mutex that covers every namespace; the slot judgement, every fence,
    /// the guard and every predicate are judged before anything is written, room is reserved before the slot row,
    /// and applying cannot fail, so one commit applies whole or not at all.
    const ATOMIC_COMMIT: bool = true;

    fn admit(&self, size: usize) -> Result<(), Fail> {
        self.engine.admit(size)
    }

    fn info(&self) -> InfoRec {
        self.engine.info_rec()
    }

    async fn read(&self, cx: Ctx<'static>, q: ReadReq, out: &mut Values) -> Result<(), Fail> {
        q.with(|read| self.engine.read(read, || cx.services().now_s(), out))
    }

    async fn scan(&self, _cx: Ctx<'static>, q: ScanReq, out: &mut Rows) -> Result<(), Fail> {
        q.with(|scan| self.engine.scan(scan, out))
    }

    async fn commit(&self, cx: Ctx<'static>, c: CommitReq) -> Result<Committed, Fail> {
        // The candidate's fingerprint: the digest of exactly what core sent (an over-budget one was refused
        // before the host hashed any of it). A retry of the same candidate is the same bytes, so an equal sequence
        // with an equal fingerprint replays its recorded verdict.
        let fp = c.fingerprint()?;
        c.with(|commit| self.engine.commit(commit, fp, || cx.services().now_s()))
    }

    async fn clock(&self, cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        self.engine.clock(dataset, cx.services().now_s())
    }
}

busbar_plugin_sdk::typed_plugin!(Store, MemoryStore, former_names: "memory");

#[cfg(test)]
#[path = "tests/door_tests.rs"]
mod tests;
