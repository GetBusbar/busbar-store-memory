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
//! (two for a read of more than `INLINE_READ_ADDRESSES`, which keeps nothing per address) and `commit` one per
//! condition and mutation. A range delete walks its namespace's table. The first scan after a key change
//! indexes that table in byte order. Later pages seek directly to the prefix or cursor.

use std::collections::BinaryHeap;
use std::ops::Range;
use std::sync::{Mutex, MutexGuard};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::plumbing::{
    self as slot, CommitSlot, Cond, Judgement, Mut, SlotRow, Verdict,
};
use busbar_plugin_sdk::typed::store::{self as wire, room, Read, Rows, Scan, Values};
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
/// One staged PUT: the store's own copy of its key (`None` when its table already owns that key, see
/// [`owned_key`]) and of its value.
type Staged = (Option<Vec<u8>>, Value);

#[derive(Default)]
struct State {
    records: HashMap<[u8; 16], Table>,
    /// Scan token only. There is no generation record for the generation namespace itself.
    metadata_generation: u64,
    scan_indexes: HashMap<[u8; 16], ScanIndex>,
    /// writer -> one optional row per slot, grown to the highest slot used (below `MAX_SLOTS`).
    slots: HashMap<[u8; 16], Vec<Option<SlotRow>>>,
    /// The commit staging buffers, empty between commits and reused by the next one.
    scratch: Scratch,
}

/// Pack the ordered keys into one buffer so invalidating an index frees two allocations regardless
/// of the key count. Values stay in the table, so overwrites can reuse the index.
#[derive(Default)]
struct ScanIndex {
    bytes: Vec<u8>,
    keys: Vec<Range<usize>>,
}

impl ScanIndex {
    fn build(table: &Table) -> Result<Self, Fail> {
        let mut heap = BinaryHeap::new();
        heap.try_reserve_exact(table.len()).map_err(|_| limit())?;
        let mut total = 0usize;
        for key in table.keys() {
            total = total.checked_add(key.len()).ok_or_else(limit)?;
            heap.push(key.as_slice());
        }
        let mut index = Self::default();
        index.bytes.try_reserve_exact(total).map_err(|_| limit())?;
        index
            .keys
            .try_reserve_exact(table.len())
            .map_err(|_| limit())?;
        for key in heap.into_sorted_vec() {
            let start = index.bytes.len();
            index.bytes.extend_from_slice(key);
            index.keys.push(start..index.bytes.len());
        }
        Ok(index)
    }

    fn key(&self, range: &Range<usize>) -> &[u8] {
        &self.bytes[range.clone()]
    }

    fn matching(&self, prefix: &[u8], after: Option<&[u8]>) -> &[Range<usize>] {
        let start = self.keys.partition_point(|range| {
            let key = self.key(range);
            key < prefix || after.is_some_and(|cursor| key <= cursor)
        });
        let tail = &self.keys[start..];
        let end = tail.partition_point(|range| self.key(range).starts_with(prefix));
        &tail[..end]
    }
}

#[derive(Default)]
struct PutCount {
    inserts: usize,
    deleted_before: bool,
}

/// One commit's staging: each mutated namespace's count of PUTs that can insert, the copies of the records it will keep, and the
/// generation records of the namespaces it mutates for the first time.
#[derive(Default)]
struct Scratch {
    put_counts: HashMap<[u8; 16], PutCount>,
    puts: Vec<Staged>,
    first: Vec<(Vec<u8>, Value)>,
    tables: Vec<([u8; 16], Table)>,
}

impl Scratch {
    /// Retains empty staging while useful to the just-completed evaluation. The quarter-occupancy
    /// trigger gives geometric slack, like `thin`, rather than imposing a fixed request-width cap.
    /// A zero-demand or oversized buffer is dropped; keep itself never allocates or returns an error.
    fn keep(
        &mut self,
        mut put_counts: HashMap<[u8; 16], PutCount>,
        mut puts: Vec<Staged>,
        mut first: Vec<(Vec<u8>, Value)>,
        mut tables: Vec<([u8; 16], Table)>,
        demand: (usize, usize, usize, usize),
    ) {
        put_counts.clear();
        puts.clear();
        first.clear();
        tables.clear();
        self.put_counts = if demand.0 > 0 && put_counts.capacity().div_ceil(4) <= demand.0 {
            put_counts
        } else {
            HashMap::default()
        };
        self.puts = if demand.1 > 0 && puts.capacity().div_ceil(4) <= demand.1 {
            puts
        } else {
            Vec::new()
        };
        self.first = if demand.2 > 0 && first.capacity().div_ceil(4) <= demand.2 {
            first
        } else {
            Vec::new()
        };
        self.tables = if demand.3 > 0 && tables.capacity().div_ceil(4) <= demand.3 {
            tables
        } else {
            Vec::new()
        };
    }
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

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Fail> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(wire::Bad::Malformed.fail());
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

/// The bytes one answer record with a `body`-byte body takes; a size no buffer holds saturates.
fn sized(body: usize) -> usize {
    room(body)
}

fn copy(source: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut v = Vec::new();
    v.try_reserve_exact(source.len()).map_err(|_| limit())?;
    v.extend_from_slice(source);
    Ok(v)
}

/// The store's own copy of a value: one exact allocation, in custody before it is written, written once
/// (`SecureVec::extend`, the SDK's byte-at-a-time custody copy) and wiped when it is released.
fn held(source: &[u8]) -> Result<Value, Fail> {
    #[cfg(test)]
    allocation_tests::reserve_value()?;
    let mut value = SecureVec::with_capacity(source.len()).map_err(|_| limit())?;
    value.extend(source).map_err(|_| limit())?;
    Ok(value)
}

/// The key a PUT stages. `None` when its namespace's table already owns that key and no delete before the PUT
/// in its commit can take it away: the PUT then replaces the value in place and the table keeps the key it has,
/// so an overwrite copies no key. Otherwise the store's own copy, which the table will keep.
fn owned_key(
    state: &State,
    namespace: [u8; 16],
    key: &[u8],
    deleted_before: bool,
) -> Result<Option<Vec<u8>>, Fail> {
    let owned = !deleted_before
        && state
            .records
            .get(&namespace)
            .is_some_and(|table| table.contains_key(key));
    if owned {
        Ok(None)
    } else {
        copy(key).map(Some)
    }
}

/// The bytes of a READ_VALUES answer: its READ_DONE, then one VALUE record per value looked up (`None` when
/// nothing lives at that address). With no values it is the size of a bare READ_DONE.
pub(crate) fn read_room<'v>(values: impl Iterator<Item = Option<&'v [u8]>>) -> Result<usize, Fail> {
    let mut room = sized(size_of::<wire::ReadDone>());
    for value in values {
        let body = size_of::<wire::ValueRec>() + value.map_or(0, <[u8]>::len);
        room = room.saturating_add(sized(body));
        if room > OUT_MAX {
            return Err(limit());
        }
    }
    Ok(room)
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

    /// Scan generations start at zero. Only the metadata namespace keeps its counter outside the records.
    fn generation(&self, namespace: [u8; 16]) -> Result<u64, Fail> {
        if namespace == wire::GENERATION_NS {
            return Ok(self.metadata_generation);
        }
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
        let mut new_rows = None;
        let rows = match self.slots.get_mut(&writer) {
            Some(rows) => rows,
            None => new_rows.insert(Vec::new()),
        };
        let index = slot as usize;
        if rows.len() <= index {
            #[cfg(test)]
            allocation_tests::reserve_slots()?;
            rows.try_reserve(index + 1 - rows.len())
                .map_err(|_| limit())?;
            rows.resize(index + 1, None);
        }
        rows[index] = Some(row);
        if let Some(rows) = new_rows {
            self.slots.try_reserve(1).map_err(|_| limit())?;
            self.slots.insert(writer, rows);
        }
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
    pub(crate) fn admit(&self, size: usize) -> Result<(), Fail> {
        if size > self.budget {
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
    pub(crate) fn clock(&self, dataset: [u8; 16], now: u64) -> Result<wire::ClockRec, Fail> {
        self.bind(dataset)?;
        Ok(wire::ClockRec {
            observed_at: now,
            authority: self.authority,
        })
    }

    /// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails), written to the
    /// answer, reserved at its exact size. `now` is read once the lock is held. A read allocates nothing but its
    /// answer: up to [`INLINE_READ_ADDRESSES`] values are looked up once and held on the stack; a longer read is
    /// looked up twice under the same lock (once to size the answer, once to write it), so it holds nothing per
    /// address and both passes find the same values.
    pub(crate) fn read(
        &self,
        head: &Read<'_>,
        now: impl FnOnce() -> u64,
        out: &mut Values,
    ) -> Result<(), Fail> {
        #[cfg(test)]
        let mut out = compat_tests::Observed(out);
        self.bind(head.dataset)?;
        let state = self.guard()?;
        let now = now();
        let done = |code| wire::ReadDone {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        if !permits(&head.guard, now)? {
            out.reserve(read_room(std::iter::empty())?);
            return out.done(&done(wire::READ_TIME_GUARD_FAILED));
        }
        let records: &State = &state;
        let count = head.count();
        if count <= INLINE_READ_ADDRESSES {
            let mut few = [None; INLINE_READ_ADDRESSES];
            for (place, (namespace, key)) in few.iter_mut().zip(head.addresses()) {
                *place = records.get(namespace, key);
            }
            out.reserve(read_room(few.iter().take(count).copied())?);
            out.done(&done(wire::READ_VALUES))?;
            for value in few.iter().take(count) {
                out.value(*value)?;
            }
        } else {
            let values = move || {
                head.addresses()
                    .map(move |(namespace, key)| records.get(namespace, key))
            };
            out.reserve(read_room(values())?);
            out.done(&done(wire::READ_VALUES))?;
            for value in values() {
                out.value(value)?;
            }
        }
        Ok(())
    }

    /// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value, and no more than the
    /// [`OUT_MAX`] answer holds), NEXT when more remain, written to the answer, reserved at its exact size.
    pub(crate) fn scan(&self, head: &Scan<'_>, out: &mut Rows) -> Result<(), Fail> {
        #[cfg(test)]
        let mut out = compat_tests::Observed(out);
        let (prefix, after) = (head.prefix, head.after);
        if head.unknown_flags {
            return Err(wire::Bad::Malformed.fail());
        }
        self.bind(head.dataset)?;
        let allow_change = head.allow_change;
        let pinned = head.pinned;
        let max_rows = usize::try_from(head.max_rows).unwrap_or(usize::MAX);
        let max_bytes = usize::try_from(head.max_bytes).unwrap_or(usize::MAX);
        if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        let mut state = self.guard()?;
        let generation = state.generation(head.namespace)?;
        let mut room = sized(size_of::<wire::ScanDone>());
        if !allow_change && pinned && head.generation != generation {
            out.reserve(room);
            out.done(&wire::ScanDone {
                code: wire::SCAN_STALE,
                continuation: wire::SCAN_EXHAUSTED,
                generation,
            })?;
            return Ok(());
        }
        let state = &mut *state;
        let table = state.records.get(&head.namespace);
        if let Some(table) = table.filter(|_| !state.scan_indexes.contains_key(&head.namespace)) {
            state.scan_indexes.try_reserve(1).map_err(|_| limit())?;
            state
                .scan_indexes
                .insert(head.namespace, ScanIndex::build(table)?);
        }
        let empty = ScanIndex::default();
        let index = state.scan_indexes.get(&head.namespace).unwrap_or(&empty);
        let matches = index.matching(prefix, after);
        let value_at = |key: &[u8]| {
            table
                .and_then(|t| t.get(key))
                .map(|value| value.as_slice())
                .ok_or_else(corrupt)
        };
        let mut used = 0usize;
        let mut rows = 0usize;
        for range in matches.iter().take(max_rows) {
            let key = index.key(range);
            let value = value_at(key)?;
            let size = key.len().checked_add(value.len()).ok_or_else(limit)?;
            let row_room = sized(size_of::<wire::RowRec>().saturating_add(size));
            // `room` never passes OUT_MAX, so the subtraction cannot wrap.
            if size > max_bytes - used || row_room > OUT_MAX - room {
                break;
            }
            used += size;
            rows += 1;
            room += row_room;
        }
        // When rows remain, NEXT must fit too: give back the page's last rows until it does. Dropping a row with
        // a short key can leave one with a longer key last, so this loops.
        while rows > 0 && rows < matches.len() {
            let last = index.key(&matches[rows - 1]);
            if sized(last.len()) <= OUT_MAX - room {
                break;
            }
            room -= sized(size_of::<wire::RowRec>() + last.len() + value_at(last)?.len());
            rows -= 1;
        }
        let (page, rest) = matches.split_at(rows);
        let cursor = match (page.last(), rest.is_empty()) {
            (_, true) => None,
            (Some(last), false) => Some(index.key(last)),
            (None, false) => {
                return Err(invalid(
                    "one row is larger than the scan's max_bytes or the reply limit, so no page can hold it",
                ))
            }
        };
        if let Some(last) = cursor {
            room = room.saturating_add(sized(last.len()));
        }
        out.reserve(room);
        out.done(&wire::ScanDone {
            code: wire::SCAN_PAGE,
            continuation: if cursor.is_some() {
                wire::SCAN_CONTINUE
            } else {
                wire::SCAN_EXHAUSTED
            },
            generation,
        })?;
        for range in page {
            let key = index.key(range);
            out.row(key, value_at(key)?)?;
        }
        if let Some(last) = cursor {
            out.next(last)?;
        }
        Ok(())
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
        c: &slot::Commit<'_>,
        fp: [u8; 32],
        now: impl FnOnce() -> u64,
    ) -> Result<wire::Committed, Fail> {
        let mut cut = Cut::take(self.dataset);
        if cut.here() {
            return Err(cut_off());
        }
        let committed = self.commit_locked(c, fp, now)?;
        if cut.here() {
            return Err(cut_off());
        }
        Ok(committed)
    }

    fn commit_locked(
        &self,
        c: &slot::Commit<'_>,
        fp: [u8; 32],
        now: impl FnOnce() -> u64,
    ) -> Result<wire::Committed, Fail> {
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
        // The single mutex covers every namespace, so we only need each namespace's count of PUTs that can
        // insert (an overwrite in place adds no entry) to reserve table capacity, and to advance its generation once.
        // The staging buffers the last commit left empty; a failure below releases them with what they staged.
        let Scratch {
            mut put_counts,
            mut puts,
            mut first,
            mut tables,
        } = std::mem::take(&mut state.scratch);
        if !mutations.is_empty() && state.metadata_generation == u64::MAX {
            return Err(invalid(
                "the generation namespace's scan counter is exhausted",
            ));
        }
        for m in mutations {
            let count = match put_counts.get_mut(&m.namespace) {
                Some(count) => count,
                None => {
                    put_counts.try_reserve(1).map_err(|_| limit())?;
                    put_counts.entry(m.namespace).or_default()
                }
            };
            if m.tag == wire::MUTATION_PUT {
                let key = owned_key(&state, m.namespace, m.key, count.deleted_before)?;
                count.inserts += usize::from(key.is_some());
                stage(&mut puts, (key, held(m.value)?))?;
            } else {
                // Only a delete in this namespace can remove a key before its PUT.
                count.deleted_before = true;
            }
        }
        // A namespace mutated for the first time gets its generation record; every later one advances in place.
        let mut new_tables = 0;
        for (ns, count) in &put_counts {
            if count.inserts > 0 && !state.records.contains_key(ns) {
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
        tables.try_reserve(new_tables).map_err(|_| limit())?;
        if !first.is_empty() {
            if let Some(table) = state.records.get_mut(&wire::GENERATION_NS) {
                table.try_reserve(first.len()).map_err(|_| limit())?;
            } else {
                let mut table = Table::default();
                table.try_reserve(first.len()).map_err(|_| limit())?;
                tables.push((wire::GENERATION_NS, table));
            }
        }
        for (ns, count) in &put_counts {
            let count = count.inserts;
            if count > 0 {
                if let Some(table) = state.records.get_mut(ns) {
                    table.try_reserve(count).map_err(|_| limit())?;
                } else {
                    let mut table = Table::default();
                    table.try_reserve(count).map_err(|_| limit())?;
                    tables.push((*ns, table));
                }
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
        let staged_table_count = tables.len();
        for (ns, table) in tables.drain(..) {
            state.records.entry(ns).or_insert(table);
        }
        // Measure occupied staging before draining it into the records.
        let demand = (
            put_counts.len(),
            puts.len(),
            first.len(),
            staged_table_count,
        );
        let mut staged = puts.drain(..);
        for m in mutations {
            match m.tag {
                wire::MUTATION_PUT => {
                    match staged.next() {
                        Some((Some(key), value)) => {
                            state
                                .records
                                .entry(m.namespace)
                                .or_default()
                                .insert(key, value);
                        }
                        // The table owned this key when it was staged and no delete has run since (`owned_key`),
                        // so it still does: the value is replaced in place and the old one wiped as it drops.
                        Some((None, value)) => {
                            if let Some(slot) = state
                                .records
                                .get_mut(&m.namespace)
                                .and_then(|table| table.get_mut(m.key))
                            {
                                *slot = value;
                            }
                        }
                        None => {}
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
                            table
                                .extract_if(|key, _| {
                                    key.len() as u64 == m.exact_length && key.starts_with(m.key)
                                })
                                .for_each(drop);
                        }
                    }
                }
            }
        }
        drop(staged);
        if !put_counts.is_empty() {
            state.metadata_generation += 1;
        }
        if !first.is_empty() {
            state.scan_indexes.remove(&wire::GENERATION_NS);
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
            for (key, value) in first.drain(..) {
                generations.insert(key, value);
            }
        }
        // A namespace its deletes emptied is dropped, so its table's peak capacity goes back and a later scan
        // or range delete walks nothing. Removal never allocates; an absent table reads as an empty one. One
        // its deletes only thinned gives back what it no longer holds (`thin`).
        for (ns, count) in &put_counts {
            if count.inserts > 0 || count.deleted_before {
                state.scan_indexes.remove(ns);
            }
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
        state.scratch.keep(put_counts, puts, first, tables, demand);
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
#[path = "tests/allocation_tests.rs"]
mod allocation_tests;

#[cfg(test)]
#[path = "tests/growth_tests.rs"]
mod growth_tests;

#[cfg(test)]
#[path = "tests/hotpath_tests.rs"]
pub(crate) mod hotpath_tests;

#[cfg(test)]
#[path = "tests/compat_tests.rs"]
mod compat_tests;
