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
//!
//! WHAT EACH ENTRY COSTS. Nothing is kept per commit: a slot row is overwritten in place, a generation record is
//! advanced in place, and the records are what core put and has not deleted. `read` is one lookup per address
//! and `commit` one per condition and mutation, whatever the store holds or has ever held. `scan` and a range
//! delete walk their namespace's whole table (a hash table has no order), which keeps the capacity of its
//! largest size until its deletes empty it; nothing else depends on size.

use std::collections::BinaryHeap;
use std::sync::{Mutex, MutexGuard};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::kinds::store::plumbing::{
    self as slot, CommitErr, CommitSlot, Cond, Judgement, Mut, SlotRow, Verdict,
};
use busbar_plugin_sdk::records::{record_size, tag, Rec, RecErr, Records, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::store as wire;
use foldhash::HashMap;

/// `InfoRec.physical_version`: the memory store has one physical format, the STORE-TRANSACTIONS r39 one (the
/// slot era without epoch rows is 2; nothing here persists, so there is nothing older to refuse).
pub(crate) const PHYSICAL_VERSION: u32 = 3;

/// The answer's own bound, `describe`'s `max_out`: one `read` answer or `scan` page, framing included, holds
/// at most this many bytes (the SDK `Reply`'s ceiling, 16 MiB). A scan page stops short of it.
pub(crate) const OUT_MAX: usize = 16 << 20;

const INLINE_READ_ADDRESSES: usize = 4;

type Value = SecureVec;
type Table = HashMap<Vec<u8>, Value>;
/// One address of a `read`: its namespace and its key, then (once looked up) the value found there.
type Place<'a> = ([u8; 16], Option<&'a [u8]>);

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

/// One ADDRESS of a `read`: its namespace, then its key.
fn address<'a>(rec: &Rec<'a>) -> Result<(wire::AddressRec, &'a [u8]), Fail> {
    if rec.tag == wire::tag::ADDRESS {
        Ok(rec.pod_tail()?)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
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

/// The bytes one answer record with a `body`-byte body takes; a size no buffer holds saturates.
fn sized(body: usize) -> usize {
    record_size(body).unwrap_or(usize::MAX)
}

fn copy(source: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut v = Vec::new();
    v.try_reserve_exact(source.len()).map_err(|_| limit())?;
    v.extend_from_slice(source);
    Ok(v)
}

/// `len` zero bytes, all live, in wiping custody before any value byte is written into them: one exact
/// allocation, adopted without a copy.
fn custody(len: usize) -> Result<Value, Fail> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| limit())?;
    v.resize(len, 0);
    Ok(SecureVec::from(v))
}

/// Copies value bytes one at a time, never through `memcpy`. A libc `memcpy` stages the bytes it moves in
/// caller-saved vector registers and leaves them there; the next code that saves those registers writes the
/// value onto a stack nobody wipes. A host writer that panics does exactly that: the first unwind in a
/// process makes libgcc_s resolve its lazily bound symbols, and the aarch64 glibc resolver
/// (`_dl_runtime_resolve`) saves q0..q7 on the stack (shown on the CI runners: the old memcpy path leaks one
/// copy cold, none with `LD_BIND_NOW` or after a warm-up panic). `black_box` keeps
/// the compiler from turning this loop back into a `memcpy` or a vector loop, so at most one byte is ever in
/// a register.
fn fill(into: &mut [u8], from: &[u8]) {
    for (to, byte) in into.iter_mut().zip(from) {
        *to = std::hint::black_box(*byte);
    }
}

/// The store's own copy of a value: one exact allocation, in custody before it is written, written once
/// (see [`fill`]) and wiped when it is released.
fn held(source: &[u8]) -> Result<Value, Fail> {
    #[cfg(test)]
    allocation_tests::reserve_value()?;
    let mut value = custody(source.len())?;
    fill(&mut value, source);
    Ok(value)
}

/// One ROW (`RowRec`, then the key, then the value) assembled at the front of `scratch` and handed to `out`.
/// `scratch` grows only when a row outgrows it; every byte of it is live, so its drop wipes all of it, on
/// return and on unwind alike. Not `plumbing::write_row`, whose `memcpy` leaves the value in vector registers
/// for a panicking writer's unwind to spill (see [`fill`]).
fn put_row<W: Writer>(
    out: &mut W,
    scratch: &mut Value,
    key: &[u8],
    value: &[u8],
) -> Result<(), Fail> {
    let key_len = u32::try_from(key.len()).map_err(|_| limit())?;
    let total = key.len().checked_add(value.len()).ok_or_else(limit)?;
    if scratch.len() < total {
        *scratch = custody(total)?;
    }
    let row = &mut scratch[..total];
    let (k, v) = row.split_at_mut(key.len());
    fill(k, key);
    fill(v, value);
    out.put_pod_tail(wire::tag::ROW, &wire::RowRec { key_len, _r: 0 }, row)?;
    Ok(())
}

fn stage<T>(into: &mut Vec<T>, item: T) -> Result<(), Fail> {
    into.try_reserve(1).map_err(|_| limit())?;
    into.push(item);
    Ok(())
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

    fn slot_row(&self, writer: [u8; 16], slot: u32) -> Option<&SlotRow> {
        self.slots
            .get(&writer)
            .and_then(|rows| rows.get(slot as usize))
            .and_then(Option::as_ref)
    }

    /// Records one evaluated verdict over the slot's last one, reserving first so nothing is half written.
    fn record(&mut self, writer: [u8; 16], slot: u32, row: SlotRow) -> Result<(), Fail> {
        let rows = match self.slots.get_mut(&writer) {
            Some(rows) => rows,
            None => {
                self.slots.try_reserve(1).map_err(|_| limit())?;
                self.slots.entry(writer).or_default()
            }
        };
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

    /// Refuses a request longer than `input_budget_bytes`, before any work is done on it.
    pub(crate) fn admit(&self, request: &[u8]) -> Result<(), Fail> {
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

    /// `clock`: the authoritative UTC for the dataset, as its CLOCK record.
    pub(crate) fn clock(&self, dataset: &[u8], now: u64) -> Result<wire::ClockRec, Fail> {
        self.bind(
            dataset
                .try_into()
                .map_err(|_| invalid("a dataset is 16 bytes"))?,
        )?;
        Ok(wire::ClockRec {
            observed_at: now,
            authority: self.authority,
        })
    }

    /// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails), written to the
    /// writer `open` makes for the answer's exact size. `now` is read once the lock is held.
    pub(crate) fn read<W: Writer>(
        &self,
        req: &[u8],
        now: impl FnOnce() -> u64,
        open: impl FnOnce(usize) -> W,
    ) -> Result<W, Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        // Each address, then in its place the value found: a few places on the stack for the usual read, a list
        // for the rest of a longer one.
        let mut few = [([0; 16], None); INLINE_READ_ADDRESSES];
        let mut many: Vec<Place<'_>> = Vec::new();
        let mut count = 0usize;
        while let Some(rec) = next(&mut recs)? {
            let (at, key) = address(&rec)?;
            match few.get_mut(count) {
                Some(place) => *place = (at.namespace, Some(key)),
                None => stage(&mut many, (at.namespace, Some(key)))?,
            }
            count += 1;
        }
        self.bind(head.dataset)?;
        let state = self.guard()?;
        let now = now();
        let done = |code| wire::ReadDone {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        let mut room = sized(size_of::<wire::ReadDone>());
        if !permits(&head.guard, now)? {
            let mut out = open(room);
            out.put_pod(wire::tag::READ_DONE, &done(wire::READ_TIME_GUARD_FAILED))?;
            return Ok(out);
        }
        for (namespace, place) in few.iter_mut().take(count).chain(&mut many) {
            *place = place.and_then(|key| state.get(*namespace, key));
            let body = size_of::<wire::ValueRec>() + place.map_or(0, <[u8]>::len);
            room = room.saturating_add(sized(body));
        }
        let mut out = open(room);
        out.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES))?;
        for (_, value) in few.iter().take(count).chain(&many) {
            match *value {
                Some(value) => {
                    out.put_pod_tail(wire::tag::VALUE, &wire::ValueRec { found: 1, _r: 0 }, value)?
                }
                None => out.put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?,
            }
        }
        Ok(out)
    }

    /// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value, and no more than the
    /// [`OUT_MAX`] answer holds), NEXT when more remain, written to the writer `open` makes for the answer's exact
    /// size.
    pub(crate) fn scan<W: Writer>(
        &self,
        req: &[u8],
        open: impl FnOnce(usize) -> W,
    ) -> Result<W, Fail> {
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
        let mut room = sized(size_of::<wire::ScanDone>());
        if !allow_change && pinned && head.generation != generation {
            let mut out = open(room);
            out.put_pod(
                wire::tag::SCAN_DONE,
                &wire::ScanDone {
                    code: wire::SCAN_STALE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation,
                },
            )?;
            return Ok(out);
        }
        let table = state.records.get(&head.namespace);
        // Keep at most one page and one lookahead. Every distinct key except the empty key costs at
        // least one byte. For a nonempty prefix every matching key costs at least its length.
        let byte_rows = if prefix.is_empty() {
            max_bytes.saturating_add(1)
        } else {
            max_bytes / prefix.len()
        };
        // Every row costs at least an empty ROW record of the answer, so no page holds more than this many.
        let reply_rows = OUT_MAX / sized(size_of::<wire::RowRec>());
        let keep = table
            .map_or(0, HashMap::len)
            .min(max_rows.min(byte_rows).min(reply_rows).saturating_add(1));
        let mut heap: BinaryHeap<(&[u8], &[u8])> = BinaryHeap::new();
        if prefix.is_empty() && after.is_none() {
            heap.try_reserve_exact(keep).map_err(|_| limit())?;
        }
        for (key, value) in table.into_iter().flatten() {
            if key.starts_with(prefix) && after.is_none_or(|a| key.as_slice() > a) {
                if heap.len() < keep {
                    // Filtered scans allocate only as matches arrive, up to the same page bound.
                    if heap.len() == heap.capacity() {
                        let grow = heap.len().max(4).min(keep - heap.len());
                        heap.try_reserve_exact(grow).map_err(|_| limit())?;
                    }
                    heap.push((key.as_slice(), value.as_slice()));
                } else if let Some(mut largest) = heap.peek_mut() {
                    if key.as_slice() < largest.0 {
                        *largest = (key.as_slice(), value.as_slice());
                    }
                }
            }
        }
        // Ascending, in the heap's own buffer; the page is its leading rows.
        let matches = heap.into_sorted_vec();
        let mut used = 0usize;
        let mut rows = 0usize;
        for (key, value) in &matches {
            let size = key.len().checked_add(value.len()).ok_or_else(limit)?;
            let row_room = sized(size_of::<wire::RowRec>().saturating_add(size));
            // `room` never passes OUT_MAX, so the subtraction cannot wrap.
            if rows == max_rows || size > max_bytes - used || row_room > OUT_MAX - room {
                break;
            }
            used += size;
            rows += 1;
            room += row_room;
        }
        // When rows remain, NEXT must fit too: give back the page's last rows until it does. Dropping a row with
        // a short key can leave one with a longer key last, so this loops.
        while rows > 0 && rows < matches.len() {
            let Some((last, value)) = matches.get(rows - 1) else {
                break;
            };
            if sized(last.len()) <= OUT_MAX - room {
                break;
            }
            room -= sized(size_of::<wire::RowRec>() + last.len() + value.len());
            rows -= 1;
        }
        let (page, rest) = matches.split_at(rows);
        let cursor = match (page.last(), rest.is_empty()) {
            (_, true) => None,
            (Some((last, _)), false) => Some(*last),
            (None, false) => {
                return Err(invalid(
                    "one row is larger than the scan's max_bytes or the reply limit, so no page can hold it",
                ))
            }
        };
        if let Some(last) = cursor {
            room = room.saturating_add(sized(last.len()));
        }
        let mut out = open(room);
        out.put_pod(
            wire::tag::SCAN_DONE,
            &wire::ScanDone {
                code: wire::SCAN_PAGE,
                continuation: if cursor.is_some() {
                    wire::SCAN_CONTINUE
                } else {
                    wire::SCAN_EXHAUSTED
                },
                generation,
            },
        )?;
        let mut scratch = SecureVec::new();
        for (key, value) in page {
            put_row(&mut out, &mut scratch, key, value)?;
        }
        if let Some(last) = cursor {
            out.put(wire::tag::NEXT, last)?;
        }
        Ok(out)
    }

    /// `commit`: STORE-TRANSACTIONS §2.5 M1, one atomic transaction over the one lock; the answer is its
    /// COMMITTED record. `fp` is the candidate's fingerprint (the digest of the request bytes), `now` the
    /// store's own UTC, read once the lock is held.
    ///
    /// The locked section is this store's one native write (`FB_ATOMIC_COMMIT`): every judgement and every
    /// reservation comes before its first in-place write, nothing after that can fail, and no other entry sees the
    /// state between two of its writes. A [`Cut`] armed by the native conformance subject cuts the commit before
    /// it (nothing applied) or after it (all applied, the answer lost).
    pub(crate) fn commit(
        &self,
        req: &[u8],
        fp: [u8; 32],
        now: impl FnOnce() -> u64,
    ) -> Result<wire::Committed, Fail> {
        let mut cut = Cut::take(self.dataset);
        if cut.here() {
            return Err(cut_off());
        }
        let committed = self.commit_locked(req, fp, now)?;
        if cut.here() {
            return Err(cut_off());
        }
        Ok(committed)
    }

    fn commit_locked(
        &self,
        req: &[u8],
        fp: [u8; 32],
        now: impl FnOnce() -> u64,
    ) -> Result<wire::Committed, Fail> {
        self.admit(req)?;
        let c = slot::try_decode_commit(Records::new(req)).map_err(|e| match e {
            slot::PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
            slot::PrepareErr::Allocation => limit(),
            slot::PrepareErr::Commit(CommitErr::Refused) => invalid("a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0"),
        })?;
        // Step 1: bind to the opened dataset (the slot fields were validated by the decode).
        self.bind(c.head.id.dataset)?;
        let mut state = self.guard()?;
        let now = now();
        let answer = |code| wire::Committed {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        let writer = c.head.id.writer;
        let slotted = match c.head.slot {
            CommitSlot::Slotted { slot: index, seq } => Some((index, seq)),
            CommitSlot::SelfFenced => None,
        };
        // Step 2: the slot record. Replay, STALE and OPID_CONFLICT each write nothing.
        if let Some((index, seq)) = slotted {
            let row = state.slot_row(writer, index);
            match slot::judge(row, seq, &fp) {
                Judgement::Fresh => {}
                Judgement::Stale => return Ok(answer(wire::COMMIT_STALE)),
                Judgement::OpIdConflict => return Ok(answer(wire::COMMIT_OPID_CONFLICT)),
                Judgement::Replay => {
                    return row
                        .map(|row| row.replay(self.authority))
                        .ok_or_else(corrupt)
                }
            }
        }
        // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
        if !c.head.fences.iter().all(|f| condition_holds(&state, f)) {
            return Ok(answer(wire::COMMIT_FENCED));
        }
        // Step 4: the time guard, then the predicates, are the verdict. Every evaluated verdict is recorded.
        let verdict = if !permits(&c.head.guard, now)? {
            Verdict::TimeGuard
        } else if !c.predicates.iter().all(|p| condition_holds(&state, p)) {
            Verdict::Conflict
        } else {
            Verdict::Applied
        };
        // Step 5: copy what the store will keep and reserve its room, then write the slot record (whose own
        // reservation is the last thing that can fail, before anything is applied) and apply, which cannot fail.
        // Only an applied verdict has mutations to apply.
        let mutations: &[Mut<'_>] = if verdict == Verdict::Applied {
            &c.mutations
        } else {
            &[]
        };
        // The single mutex covers every namespace, so we only need each namespace's PUT count
        // to reserve table capacity and advance its generation once.
        let mut put_counts: HashMap<[u8; 16], usize> = HashMap::default();
        let mut puts: Vec<(Vec<u8>, Value)> = Vec::new();
        for m in mutations {
            let is_put = m.tag == wire::MUTATION_PUT;
            if let Some(count) = put_counts.get_mut(&m.namespace) {
                *count += usize::from(is_put);
            } else {
                put_counts.try_reserve(1).map_err(|_| limit())?;
                put_counts.insert(m.namespace, usize::from(is_put));
            }
            if is_put {
                stage(&mut puts, (copy(m.key)?, held(m.value)?))?;
            }
        }
        // A namespace mutated for the first time gets its generation record; every later one advances in place.
        let mut first: Vec<(Vec<u8>, Value)> = Vec::new();
        let mut new_tables = 0;
        for (ns, &count) in &put_counts {
            if count > 0 && !state.records.contains_key(ns) {
                new_tables += 1;
            }
            match state.generation(*ns)? {
                0 => stage(&mut first, (copy(ns)?, held(&1u64.to_le_bytes())?))?,
                u64::MAX => return Err(invalid("a namespace's generation counter is exhausted")),
                _ => {}
            }
        }
        if !first.is_empty() && !state.records.contains_key(&wire::GENERATION_NS) {
            new_tables += 1;
        }
        state.records.try_reserve(new_tables).map_err(|_| limit())?;
        if !first.is_empty() {
            state
                .records
                .entry(wire::GENERATION_NS)
                .or_default()
                .try_reserve(first.len())
                .map_err(|_| limit())?;
        }
        for (ns, &count) in &put_counts {
            if count > 0 {
                state
                    .records
                    .entry(*ns)
                    .or_default()
                    .try_reserve(count)
                    .map_err(|_| limit())?;
            }
        }
        if let Some((index, seq)) = slotted {
            let row = SlotRow {
                seq,
                fp,
                verdict,
                observed: now,
            };
            state.record(writer, index, row)?;
        }
        let mut puts = puts.into_iter();
        for m in mutations {
            match m.tag {
                wire::MUTATION_PUT => {
                    if let Some((key, value)) = puts.next() {
                        state
                            .records
                            .entry(m.namespace)
                            .or_default()
                            .insert(key, value);
                    }
                }
                // G1: the store's per-writer delete of every slot record. The decode admits a `SLOT_NS`
                // mutation only as this range, with the 16-byte writer as its prefix (G2).
                _ if m.namespace == wire::SLOT_NS => {
                    if let Ok(closed) = <[u8; 16]>::try_from(m.key) {
                        state.slots.remove(&closed);
                    }
                }
                // The decode admits no other tag than a delete and a range delete.
                other => {
                    if let Some(table) = state.records.get_mut(&m.namespace) {
                        if other == wire::MUTATION_DELETE {
                            table.remove(m.key);
                        } else {
                            table.retain(|key, _| {
                                !(key.len() as u64 == m.exact_length && key.starts_with(m.key))
                            });
                        }
                    }
                }
            }
        }
        if let Some(generations) = state.records.get_mut(&wire::GENERATION_NS) {
            for ns in put_counts.keys() {
                if let Some(bytes) = generations
                    .get_mut(ns.as_slice())
                    .and_then(|value| <&mut [u8; 8]>::try_from(&mut **value).ok())
                {
                    *bytes = (u64::from_le_bytes(*bytes) + 1).to_le_bytes();
                }
            }
            for (key, value) in first {
                generations.insert(key, value);
            }
        }
        // A namespace its deletes emptied is dropped, so its table's peak capacity goes back and a later scan
        // or range delete walks nothing. Removal never allocates; an absent table reads as an empty one. One
        // its deletes only thinned gives back what it no longer holds (`thin`).
        for ns in put_counts.keys() {
            let emptied = match state.records.get_mut(ns) {
                Some(table) => {
                    thin(table);
                    table.is_empty()
                }
                None => false,
            };
            if emptied {
                state.records.remove(ns);
            }
        }
        Ok(answer(verdict.code()))
    }
}

/// Crash injection for the native conformance subject (M17, `Subject::interrupt_next_commit`): a test arms the NEXT
/// commit on one dataset to be cut after a number of its native writes, as a killed process cuts it. Outside
/// `cfg(test)` nothing can arm one and every commit runs whole.
pub(crate) struct Cut(Option<usize>);

impl Cut {
    /// The cut armed for this dataset's next commit; taking it disarms it.
    pub(crate) fn take(dataset: [u8; 16]) -> Self {
        #[cfg(test)]
        let armed = cut::take(dataset);
        #[cfg(not(test))]
        let armed = {
            let _ = dataset;
            None
        };
        Self(armed)
    }

    /// The commit is about to make its next native write (after its last one: to answer). Whether it is cut here,
    /// every write the cut was armed with having been made.
    pub(crate) fn here(&mut self) -> bool {
        match &mut self.0 {
            Some(0) => true,
            Some(left) => {
                *left -= 1;
                false
            }
            None => false,
        }
    }
}

/// A commit cut by [`Cut`]: the answer is lost, as a killed process loses it.
fn cut_off() -> Fail {
    Fail::failed_because(
        failed::F_UNAVAILABLE,
        "the commit was cut by the test's crash injection",
    )
}

/// The armed cuts, per dataset (tests only).
#[cfg(test)]
pub(crate) mod cut {
    use std::sync::{Mutex, PoisonError};

    static ARMED: Mutex<Vec<([u8; 16], usize)>> = Mutex::new(Vec::new());

    /// Arms `dataset`'s next commit to be cut after `writes` of its native writes.
    pub(crate) fn arm(dataset: [u8; 16], writes: usize) {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        armed.retain(|(at, _)| *at != dataset);
        armed.push((dataset, writes));
    }

    pub(super) fn take(dataset: [u8; 16]) -> Option<usize> {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        let at = armed.iter().position(|(at, _)| *at == dataset)?;
        Some(armed.swap_remove(at).1)
    }
}

/// W-RETAINED (engine PT2 cause F): a table its deletes left at most a quarter full is rebuilt at twice what it
/// holds. A delete frees a record's value, but the table keeps its bucket array, so a namespace whose backlog
/// peaked once held that peak for the life of the process. The records move (their values are not copied).
/// The rebuild is paid for by the deletes that made the slack: the next one needs the table to fall to a
/// quarter of the new capacity. If the smaller table cannot be reserved, the table stays as it is. This is no
/// bound on what a table may hold. An empty table is the caller's to drop.
fn thin(table: &mut Table) {
    if table.is_empty() || table.len() > table.capacity() / 4 {
        return;
    }
    let mut smaller = Table::default();
    if smaller.try_reserve(table.len().saturating_mul(2)).is_err() {
        return;
    }
    smaller.extend(table.drain());
    *table = smaller;
}

/// One FENCE or PREDICATE against the pre-mutation state (a condition on `GENERATION_NS` names the namespace
/// whose generation record it reads: the plain lookup, since the record sits in that namespace).
fn condition_holds(state: &State, c: &Cond<'_>) -> bool {
    slot::holds(c.tag, c.expected, state.get(c.namespace, c.key))
}

#[cfg(test)]
#[path = "tests/custody_tests.rs"]
mod custody_tests;

#[cfg(test)]
#[path = "tests/allocation_tests.rs"]
mod allocation_tests;

#[cfg(test)]
#[path = "tests/growth_tests.rs"]
mod growth_tests;
