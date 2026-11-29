// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine's tests drive it with request bytes, as core sends them: these entries decode them as the SDK's store
//! adapter does (its budget first, then the views) and hand the answer to the writer a test opens at its size, so
//! the tests read the same records the image answers.

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::kinds::store::plumbing::{try_decode_commit, CommitErr, PrepareErr};
use busbar_plugin_sdk::records::{Records, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::{Read, Rows, Scan, Values};

use crate::engine::Engine;

fn reopen<W: Writer>(bytes: &[u8], open: impl FnOnce(usize) -> W) -> Result<W, Fail> {
    let mut out = open(bytes.len());
    for rec in Records::new(bytes) {
        let rec = rec?;
        out.put(rec.tag, rec.body)?;
    }
    Ok(out)
}

impl Engine {
    pub(crate) fn read_req<W: Writer>(
        &self,
        req: &[u8],
        now: impl FnOnce() -> u64,
        open: impl FnOnce(usize) -> W,
    ) -> Result<W, Fail> {
        self.admit(req.len())?;
        let mut out = Values::new();
        self.read(&Read::parse(req)?, now, &mut out)?;
        reopen(out.bytes(), open)
    }

    pub(crate) fn scan_req<W: Writer>(
        &self,
        req: &[u8],
        open: impl FnOnce(usize) -> W,
    ) -> Result<W, Fail> {
        self.admit(req.len())?;
        let mut out = Rows::new();
        self.scan(&Scan::parse(req)?, &mut out)?;
        reopen(out.bytes(), open)
    }

    pub(crate) fn commit_req(
        &self,
        req: &[u8],
        fp: [u8; 32],
        now: impl FnOnce() -> u64,
    ) -> Result<wire::Committed, Fail> {
        self.admit(req.len())?;
        let c = try_decode_commit(Records::new(req)).map_err(|e| match e {
            PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
            PrepareErr::Allocation => Fail::failed(failed::F_LIMIT),
            PrepareErr::Commit(CommitErr::Refused) => Fail::refused_because(
                refused::R_INVALID,
                "a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0",
            ),
        })?;
        self.commit(&c, fp, now)
    }

    pub(crate) fn clock_req(&self, dataset: &[u8], now: u64) -> Result<wire::ClockRec, Fail> {
        let dataset = <[u8; 16]>::try_from(dataset)
            .map_err(|_| Fail::refused_because(refused::R_INVALID, "a dataset is 16 bytes"))?;
        self.clock(dataset, now)
    }
}
