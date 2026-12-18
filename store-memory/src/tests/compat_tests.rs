// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine's tests drive it with request bytes, as core sends them: these entries decode them as the SDK's store
//! adapter does (its budget first, then the views). Tests inspect the original SDK replies and their reservations.

use std::cell::Cell;
use std::ops::{Deref, DerefMut};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::kinds::store::plumbing::{try_decode_commit, CommitErr, PrepareErr};
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::{Read, Rows, Scan, Values};

use crate::engine::Engine;

thread_local! {
    static RESERVATIONS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// Intercept every reserve on the SDK writer and forward all other operations unchanged.
pub(super) struct Observed<'a, T>(pub(super) &'a mut T);

impl<T> Deref for Observed<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0
    }
}

impl<T> DerefMut for Observed<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0
    }
}

impl Observed<'_, Values> {
    pub(super) fn reserve(&mut self, bytes: usize) {
        observe_reservation(self.0.bytes(), bytes);
        self.0.reserve(bytes);
    }
}

impl Observed<'_, Rows> {
    pub(super) fn reserve(&mut self, bytes: usize) {
        observe_reservation(self.0.bytes(), bytes);
        self.0.reserve(bytes);
    }
}

fn observe_reservation(written: &[u8], bytes: usize) {
    assert!(written.is_empty(), "reserve before writing the reply");
    RESERVATIONS.with(|calls| calls.set((calls.get().0 + 1, bytes)));
}

fn check_reservation(bytes: &[u8]) {
    assert_eq!(
        RESERVATIONS.take(),
        (1, bytes.len()),
        "reserve the original reply once at its serialized size"
    );
}

impl Engine {
    pub(crate) fn read_req(&self, req: &[u8], now: impl FnOnce() -> u64) -> Result<Values, Fail> {
        self.admit(req.len())?;
        let mut out = Values::new();
        RESERVATIONS.set((0, 0));
        self.read(&Read::parse(req)?, now, &mut out)?;
        check_reservation(out.bytes());
        Ok(out)
    }

    pub(crate) fn scan_req(&self, req: &[u8]) -> Result<Rows, Fail> {
        self.admit(req.len())?;
        let mut out = Rows::new();
        RESERVATIONS.set((0, 0));
        self.scan(&Scan::parse(req)?, &mut out)?;
        check_reservation(out.bytes());
        Ok(out)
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
