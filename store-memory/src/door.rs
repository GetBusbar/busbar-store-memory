// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the memory store on the store kind (`busbar_plugin_abi::Store`, IF §8.1). Every method hands
//! the request bytes, the host's clock and (for `commit`) the candidate's fingerprint to the [`Engine`] and
//! returns its answer in a `Reply` allocated once at the answer's size. The store never NEEDs: its operations
//! touch only process memory, so each chain ends in its first poll and runs inline.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Digest, Hash, Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{record_size, settled, Full, Out, Pod, Reply, Writer};
use busbar_plugin_abi::{store, Store};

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

/// A one-record answer, in a block of exactly its size.
fn answer<T: Pod>(tag: u16, record: &T) -> Result<Reply, Fail> {
    let mut reply = Reply::with_capacity(record_size(size_of::<T>()).unwrap_or_default());
    reply.put_pod(tag, record)?;
    Ok(reply)
}

/// 16 random bytes that are not all zero (a zero identity reads as absent).
fn identity(h: &Host) -> Result<[u8; 16], Fail> {
    nonzero(|| Ok(h.random::<16>()?))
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
        busbar_plugin_abi::fail::failed::F_INTERNAL,
        "the host's random source answered only zeros",
    ))
}

impl Open for MemoryStore {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settled = config.with(migrate::settle)?;
        migrate::budget_floor(settled.budget)?;
        for line in &settled.removed {
            h.log(busbar_plugin_abi::host::level::WARN, line);
        }
        let engine = Engine::new(identity(h)?, identity(h)?, identity(h)?, settled.budget);
        Ok(MemoryStore {
            engine,
            canonical: settled.canonical,
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => settled::config(w, bag),
            None => Ok(()),
        }
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: the store dials nothing. k1: the same settle and floor `open` runs, so `--validate` refuses
        // what `open` refuses.
        let settled = migrate::settle(config)?;
        migrate::budget_floor(settled.budget)
    }

    fn describe(d: &mut Describe<'_>) {
        // What this store holds is lost when the process ends: `FB_EPHEMERAL`, and `info` answers DUR_EPHEMERAL.
        // `FB_ATOMIC_COMMIT` (M17): `Engine::commit` runs under the one mutex that covers every namespace; the
        // slot judgement, every fence, the guard and every predicate are judged before anything is written, room
        // is reserved before the slot row, and applying cannot fail, so one commit applies whole or not at all.
        // `max_out` is also the per-instance commit bound core sizes a commit by (12b; >= 256 KiB).
        d.facts(store::FB_EPHEMERAL | store::FB_ATOMIC_COMMIT)
            .schema(SETTINGS_SCHEMA)
            .max_out(crate::engine::OUT_MAX as u64);
    }
}

impl Store for MemoryStore {
    async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        req.with(|bytes| self.engine.read(bytes, || h.now_s(), Reply::with_capacity))
    }

    async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        req.with(|bytes| self.engine.scan(bytes, Reply::with_capacity))
    }

    async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        let done = cand.with(|bytes| {
            // An over-budget candidate is refused before the host hashes any of it.
            self.engine.admit(bytes)?;
            // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate
            // is the same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
            let mut digest = Digest::empty();
            h.digest_into(Hash::Sha256, bytes, &mut digest)?;
            let fp = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
                Fail::failed_because(
                    busbar_plugin_abi::fail::failed::F_INTERNAL,
                    "the host's SHA-256 is not 32 bytes",
                )
            })?;
            self.engine.commit(bytes, fp, || h.now_s())
        })?;
        answer(store::tag::COMMITTED, &done)
    }

    async fn clock(&self, h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
        let clock = dataset.with(|bytes| self.engine.clock(bytes, h.now_s()))?;
        answer(store::tag::CLOCK, &clock)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(store::tag::INFO, &self.engine.info_rec())?;
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Store, MemoryStore, former_names: "memory");

#[cfg(test)]
#[path = "tests/door_tests.rs"]
mod tests;
