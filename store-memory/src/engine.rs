// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ENGINE: the store's whole logic over process memory, with no `Host` in it (the kind impl in `door.rs`
//! hands it the request bytes, the host's clock and the candidate fingerprint). A store is a driver (IF §8.1):
//! it runs M1 (STORE-TRANSACTIONS §2.5) and reports facts. It decodes no control record and knows no writer,
//! epoch or closure; core fences, judges and retries.
//!
//! One mutex serializes every entry, which is M1 step 0 for a store whose commit is one serialized unit: the
//! lock set `prelude_order` states is held by holding the only lock. Slot rows (G1) live beside the records, never
//! in them, so a read or scan of `SLOT_NS` sees an ordinary empty namespace (N11). Generation records (G2) live
//! in `GENERATION_NS` of the records home, written only here and never by a mutation.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::{Mutex, MutexGuard};

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::kinds::store::plumbing::{
    self as slot, CommitErr, CommitSlot, Cond, Judgement, Mut, SlotRow, Verdict,
};
use busbar_plugin_abi::records::{tag, Rec, RecErr, Records, Writer};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::store as wire;
use foldhash::HashMap;

/// `InfoRec.physical_version`: the memory store has one physical format, the STORE-TRANSACTIONS r39 one (the
/// slot era without epoch rows is 2; nothing here persists, so there is nothing older to refuse).
pub(crate) const PHYSICAL_VERSION: u32 = 3;

type Value = SecureVec;
type Table = HashMap<Vec<u8>, Value>;

#[derive(Default)]
struct State {
    records: HashMap<[u8; 16], Table>,
    /// writer -> one optional row per slot, grown to the highest slot used (below `MAX_SLOTS`).
    slots: HashMap<[u8; 16], Vec<Option<SlotRow>>>,
}

/// One opened dataset: its three facts and its records.
pub(crate) struct Engine {
    dataset: [u8; 16],
    atomic_domain: [u8; 16],
    authority: [u8; 16],
    /// The most request bytes one entry accepts (`input_budget_bytes`; `usize::MAX` = host admission only).
    budget: usize,
    state: Mutex<State>,
}

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

fn limit() -> Fail {
    Fail::failed(failed::F_LIMIT)
}

fn corrupt() -> Fail {
    Fail::failed_because(failed::F_INTERNAL, "memory store state is inconsistent")
}

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, Fail> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(rec)) if rec.tag == tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, Fail> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
    }
}

/// Nothing may follow.
fn end(recs: &mut Records<'_>) -> Result<(), Fail> {
    match next(recs)? {
        None => Ok(()),
        Some(rec) => Err(RecErr::Unknown(rec.tag).into()),
    }
}

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Fail> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(RecErr::Size.into());
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

fn copy(source: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut v = Vec::new();
    v.try_reserve_exact(source.len()).map_err(|_| limit())?;
    v.extend_from_slice(source);
    Ok(v)
}

fn held(source: &[u8]) -> Result<Value, Fail> {
    #[cfg(test)]
    allocation_tests::reserve_value()?;
    let mut value = SecureVec::with_capacity(source.len()).map_err(|_| limit())?;
    value.extend(source).map_err(|_| limit())?;
    Ok(value)
}

fn stage<T>(into: &mut Vec<T>, item: T) -> Result<(), Fail> {
    into.try_reserve(1).map_err(|_| limit())?;
    into.push(item);
    Ok(())
}

/// A scan candidate ordered by its raw key bytes alone; keys within a table are unique.
struct Row<'a>(&'a Vec<u8>, &'a Value);

impl PartialEq for Row<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for Row<'_> {}
impl PartialOrd for Row<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Row<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(other.0)
    }
}

/// One staged effect, applied only after everything that can fail has been staged.
enum Effect {
    Put {
        ns: [u8; 16],
        key: Vec<u8>,
        value: Value,
    },
    Remove {
        ns: [u8; 16],
        key: Vec<u8>,
    },
    /// G1: the store's per-writer delete of every slot record.
    CloseSlots([u8; 16]),
}

impl State {
    fn get(&self, namespace: [u8; 16], key: &[u8]) -> Option<&[u8]> {
        self.records
            .get(&namespace)
            .and_then(|table| table.get(key))
            .map(|value| value.as_slice())
    }

    /// The generation of `namespace`: the nonzero record `commit` keeps for it, or 0 when it was never mutated.
    fn generation(&self, namespace: [u8; 16]) -> Result<u64, Fail> {
        match self.get(wire::GENERATION_NS, &namespace) {
            None => Ok(0),
            Some(bytes) => {
                let bytes: [u8; 8] = bytes.try_into().map_err(|_| corrupt())?;
                match u64::from_le_bytes(bytes) {
                    0 => Err(corrupt()),
                    n => Ok(n),
                }
            }
        }
    }

    fn slot_row(&self, writer: [u8; 16], slot: u32) -> Option<SlotRow> {
        self.slots
            .get(&writer)
            .and_then(|rows| rows.get(slot as usize))
            .copied()
            .flatten()
    }

    /// Records one evaluated verdict, reserving first so nothing is half written.
    fn record(&mut self, writer: [u8; 16], slot: u32, row: SlotRow) -> Result<(), Fail> {
        if !self.slots.contains_key(&writer) {
            self.slots.try_reserve(1).map_err(|_| limit())?;
            self.slots.insert(writer, Vec::new());
        }
        let rows = self.slots.get_mut(&writer).ok_or_else(corrupt)?;
        let index = slot as usize;
        if rows.len() <= index {
            rows.try_reserve(index + 1 - rows.len())
                .map_err(|_| limit())?;
            rows.resize(index + 1, None);
        }
        rows[index] = Some(row);
        Ok(())
    }
}

impl Engine {
    pub(crate) fn new(
        dataset: [u8; 16],
        atomic_domain: [u8; 16],
        authority: [u8; 16],
        budget: usize,
    ) -> Self {
        Self {
            dataset,
            atomic_domain,
            authority,
            budget,
            state: Mutex::new(State::default()),
        }
    }

    /// The `info` answer's record: the facts of this opened dataset (IF §8.1).
    pub(crate) fn info_rec(&self) -> wire::InfoRec {
        wire::InfoRec {
            dataset: self.dataset,
            atomic_domain: self.atomic_domain,
            clock_authority: self.authority,
            physical_version: PHYSICAL_VERSION,
            durability: wire::DUR_EPHEMERAL,
        }
    }

    fn guard(&self) -> Result<MutexGuard<'_, State>, Fail> {
        self.state
            .lock()
            .map_err(|_| Fail::failed(failed::F_UNAVAILABLE))
    }

    fn admit(&self, request: &[u8]) -> Result<(), Fail> {
        if request.len() > self.budget {
            return Err(invalid("request exceeds the configured input_budget_bytes"));
        }
        Ok(())
    }

    fn bind(&self, dataset: [u8; 16]) -> Result<(), Fail> {
        if dataset == self.dataset {
            Ok(())
        } else {
            Err(invalid(
                "request names a dataset this instance did not open",
            ))
        }
    }

    /// `clock`: the authoritative UTC for the dataset, as one CLOCK record.
    pub(crate) fn clock(
        &self,
        dataset: &[u8],
        now: u64,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        self.bind(
            dataset
                .try_into()
                .map_err(|_| invalid("a dataset is 16 bytes"))?,
        )?;
        out.put_pod(
            wire::tag::CLOCK,
            &wire::ClockRec {
                observed_at: now,
                authority: self.authority,
            },
        )?;
        Ok(())
    }

    /// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails).
    pub(crate) fn read(&self, req: &[u8], now: u64, out: &mut impl Writer) -> Result<(), Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        let mut addresses: Vec<(wire::AddressRec, &[u8])> = Vec::new();
        while let Some(rec) = next(&mut recs)? {
            if rec.tag != wire::tag::ADDRESS {
                return Err(RecErr::Unknown(rec.tag).into());
            }
            stage(&mut addresses, rec.pod_tail::<wire::AddressRec>()?)?;
        }
        self.bind(head.dataset)?;
        let state = self.guard()?;
        let done = |code| wire::ReadDone {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        if !permits(&head.guard, now)? {
            out.put_pod(wire::tag::READ_DONE, &done(wire::READ_TIME_GUARD_FAILED))?;
            return Ok(());
        }
        out.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES))?;
        for (address, key) in &addresses {
            match state.get(address.namespace, key) {
                Some(value) => {
                    out.put_pod_tail(wire::tag::VALUE, &wire::ValueRec { found: 1, _r: 0 }, value)?
                }
                None => out.put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?,
            }
        }
        Ok(())
    }

    /// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value), NEXT when more remain.
    pub(crate) fn scan(&self, req: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
        let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body;
        let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
            Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body)
        } else {
            None
        };
        end(&mut recs)?;
        if head.flags
            & !(wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE)
            != 0
        {
            return Err(RecErr::Size.into());
        }
        self.bind(head.dataset)?;
        let allow_change = head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0;
        let pinned = head.flags & wire::SCAN_FLAG_GENERATION != 0;
        let max_rows = usize::try_from(head.max_rows).unwrap_or(usize::MAX);
        let max_bytes = usize::try_from(head.max_bytes).unwrap_or(usize::MAX);
        if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        let state = self.guard()?;
        let generation = state.generation(head.namespace)?;
        if !allow_change && pinned && head.generation != generation {
            out.put_pod(
                wire::tag::SCAN_DONE,
                &wire::ScanDone {
                    code: wire::SCAN_STALE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation,
                },
            )?;
            return Ok(());
        }
        let table = state.records.get(&head.namespace);
        // Only the smallest `max_rows + 1` matching keys can reach the page or decide `more`, so keep exactly
        // those in a bounded max-heap instead of sorting every match.
        let keep = table
            .map_or(0, HashMap::len)
            .min(max_rows.saturating_add(1));
        let mut heap = BinaryHeap::new();
        heap.try_reserve_exact(keep).map_err(|_| limit())?;
        if let Some(table) = table {
            for (key, value) in table {
                if key.starts_with(prefix) && after.is_none_or(|a| key.as_slice() > a) {
                    if heap.len() < keep {
                        heap.push(Row(key, value));
                    } else if let Some(mut largest) = heap.peek_mut() {
                        if key < largest.0 {
                            *largest = Row(key, value);
                        }
                    }
                }
            }
        }
        // Ascending, in the heap's own buffer.
        let matches = heap.into_sorted_vec();
        let mut page: Vec<&Row<'_>> = Vec::new();
        page.try_reserve_exact(matches.len().min(max_rows))
            .map_err(|_| limit())?;
        let mut used = 0usize;
        let mut more = false;
        for row in &matches {
            let size = row.0.len().checked_add(row.1.len()).ok_or_else(limit)?;
            if page.len() == max_rows || size > max_bytes - used {
                more = true;
                break;
            }
            used += size;
            page.push(row);
        }
        if more && page.is_empty() {
            return Err(invalid(
                "one row is larger than the scan's max_bytes, so no page can hold it",
            ));
        }
        out.put_pod(
            wire::tag::SCAN_DONE,
            &wire::ScanDone {
                code: wire::SCAN_PAGE,
                continuation: if more {
                    wire::SCAN_CONTINUE
                } else {
                    wire::SCAN_EXHAUSTED
                },
                generation,
            },
        )?;
        let mut last: &[u8] = &[];
        let mut scratch = SecureVec::new();
        for row in &page {
            slot::write_row(out, &mut scratch, row.0, row.1).map_err(|e| match e {
                slot::RowErr::Full(e) => Fail::from(e),
                slot::RowErr::Size | slot::RowErr::Allocation => limit(),
            })?;
            last = row.0.as_slice();
        }
        if more {
            out.put(wire::tag::NEXT, last)?;
        }
        Ok(())
    }

    /// `commit`: STORE-TRANSACTIONS §2.5 M1, one atomic transaction over the one lock. `fp` is the candidate's
    /// fingerprint (the digest of the request bytes), `now` the store's own UTC.
    pub(crate) fn commit(
        &self,
        req: &[u8],
        fp: [u8; 32],
        now: u64,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        self.admit(req)?;
        let c = slot::try_decode_commit(Records::new(req)).map_err(|e| match e {
            slot::PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
            slot::PrepareErr::Allocation => limit(),
            slot::PrepareErr::Commit(CommitErr::Refused) => invalid("a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0"),
        })?;
        let plan = slot::try_prelude_order(
            c.head
                .fences
                .iter()
                .chain(&c.predicates)
                .map(|c| (&c.namespace, c.key, slot::Use::Condition))
                .chain(
                    c.mutations
                        .iter()
                        .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
                ),
        )
        .map_err(|_| limit())?;
        // Step 1: bind to the opened dataset (the slot fields were validated by the decode).
        self.bind(c.head.id.dataset)?;
        let answer = |code: u32, observed_at: u64| wire::Committed {
            code,
            _r: 0,
            observed_at,
            authority: self.authority,
        };
        let mut state = self.guard()?;
        let writer = c.head.id.writer;
        // Step 2: the slot record. Replay, STALE and OPID_CONFLICT each write nothing.
        if let CommitSlot::Slotted { slot: index, seq } = c.head.slot {
            let row = state.slot_row(writer, index);
            match slot::judge(row.as_ref(), seq, &fp) {
                Judgement::Fresh => {}
                Judgement::Stale => {
                    out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_STALE, now))?;
                    return Ok(());
                }
                Judgement::OpIdConflict => {
                    out.put_pod(
                        wire::tag::COMMITTED,
                        &answer(wire::COMMIT_OPID_CONFLICT, now),
                    )?;
                    return Ok(());
                }
                Judgement::Replay => {
                    let row = row.ok_or_else(corrupt)?;
                    out.put_pod(wire::tag::COMMITTED, &row.replay(self.authority))?;
                    return Ok(());
                }
            }
        }
        // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
        if !c.head.fences.iter().all(|f| condition_holds(&state, f)) {
            out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_FENCED, now))?;
            return Ok(());
        }
        // Step 4: the time guard, then the predicates, are the verdict. Every evaluated verdict is recorded.
        let verdict = if !permits(&c.head.guard, now)? {
            Some(Verdict::TimeGuard)
        } else if !c.predicates.iter().all(|p| condition_holds(&state, p)) {
            Some(Verdict::Conflict)
        } else {
            None
        };
        let row = |verdict: Verdict| SlotRow {
            seq: match c.head.slot {
                CommitSlot::Slotted { seq, .. } => seq,
                CommitSlot::SelfFenced => 0,
            },
            fp,
            verdict,
            observed: now,
        };
        if let Some(verdict) = verdict {
            if let CommitSlot::Slotted { slot: index, .. } = c.head.slot {
                state.record(writer, index, row(verdict))?;
            }
            out.put_pod(wire::tag::COMMITTED, &answer(verdict.code(), now))?;
            return Ok(());
        }
        // Step 5: stage every effect (the only part that can fail), reserve room, then write the slot record
        // and apply, none of which can fail.
        let mut effects: Vec<Effect> = Vec::new();
        for m in &c.mutations {
            stage_mutation(&state, m, &mut effects)?;
        }
        for ns in plan
            .iter()
            .filter_map(|(ns, exclusive)| exclusive.then_some(*ns))
        {
            let next = state
                .generation(ns)?
                .checked_add(1)
                .ok_or_else(|| invalid("a namespace's generation counter is exhausted"))?;
            stage(
                &mut effects,
                Effect::Put {
                    ns: wire::GENERATION_NS,
                    key: copy(&ns)?,
                    value: held(&next.to_le_bytes())?,
                },
            )?;
        }
        let mut inserts: Vec<([u8; 16], usize)> = Vec::new();
        for effect in &effects {
            if let Effect::Put { ns, .. } = effect {
                match inserts.iter().position(|(seen, _)| seen == ns) {
                    Some(at) => inserts[at].1 += 1,
                    None => stage(&mut inserts, (*ns, 1))?,
                }
            }
        }
        state
            .records
            .try_reserve(inserts.len())
            .map_err(|_| limit())?;
        for (ns, count) in inserts {
            state
                .records
                .entry(ns)
                .or_default()
                .try_reserve(count)
                .map_err(|_| limit())?;
        }
        if let CommitSlot::Slotted { slot: index, .. } = c.head.slot {
            state.record(writer, index, row(Verdict::Applied))?;
        }
        for effect in effects {
            match effect {
                Effect::Put { ns, key, value } => {
                    state.records.entry(ns).or_default().insert(key, value);
                }
                Effect::Remove { ns, key } => {
                    if let Some(table) = state.records.get_mut(&ns) {
                        table.remove(&key);
                    }
                }
                Effect::CloseSlots(closed) => {
                    state.slots.remove(&closed);
                }
            }
        }
        out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_APPLIED, now))?;
        Ok(())
    }
}

/// One FENCE or PREDICATE against the pre-mutation state (a condition on `GENERATION_NS` names the namespace
/// whose generation record it reads: the plain lookup, since the record sits in that namespace).
fn condition_holds(state: &State, c: &Cond<'_>) -> bool {
    slot::holds(c.tag, c.expected, state.get(c.namespace, c.key))
}

/// Stages one mutation's effects against the pre-mutation state (a `DeleteRange` selects its keys now).
fn stage_mutation(state: &State, m: &Mut<'_>, effects: &mut Vec<Effect>) -> Result<(), Fail> {
    match m.tag {
        wire::MUTATION_PUT => stage(
            effects,
            Effect::Put {
                ns: m.namespace,
                key: copy(m.key)?,
                value: held(m.value)?,
            },
        ),
        wire::MUTATION_DELETE => stage(
            effects,
            Effect::Remove {
                ns: m.namespace,
                key: copy(m.key)?,
            },
        ),
        wire::MUTATION_DELETE_RANGE if m.namespace == wire::SLOT_NS => {
            // The decode guarantees a 16-byte writer prefix (G2).
            let writer = <[u8; 16]>::try_from(m.key).map_err(|_| corrupt())?;
            stage(effects, Effect::CloseSlots(writer))
        }
        wire::MUTATION_DELETE_RANGE => {
            if let Some(table) = state.records.get(&m.namespace) {
                for key in table.keys() {
                    if key.starts_with(m.key) && key.len() as u64 == m.exact_length {
                        stage(
                            effects,
                            Effect::Remove {
                                ns: m.namespace,
                                key: copy(key)?,
                            },
                        )?;
                    }
                }
            }
            Ok(())
        }
        // The decode admits only the three mutation tags.
        _ => Err(corrupt()),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/custody_tests.rs"]
mod custody_tests;

#[cfg(test)]
#[path = "tests/allocation_tests.rs"]
mod allocation_tests;
