// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The normal neutral Store primitive implementation.
//! With no configured budget the host supplies admission; allocations here are fallible.
use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::store::v4::backend::{Backend, CommitSlot, Committed};
use busbar_contract::abi::sdk::store::{Op, Step};
use busbar_contract::persistence::{control, *};
use busbar_contract::Secret;
use foldhash::HashMap;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

busbar_contract::own_seal!(Own);
// Both linked registration and the plugin export use this primitive door.
busbar_contract::store_v4_door!(
    MemoryV4,
    "busbar-store-memory",
    env!("CARGO_PKG_VERSION"),
    1024,
    settings_schema: busbar_contract::abi::mechanism::call::Blob::json(include_bytes!("settings.schema.json")),
    migrate: busbar_contract::abi::sdk::migrate::Migrator<crate::migration::MemoryMigration>,
);
type Value = Secret<Vec<u8>, Own>;
type NamespaceRecords = HashMap<Vec<u8>, Value>;
type ReceiptKey = ([u8; 16], [u8; 16]);
/// Minimum receipt age before collection, in this process's monotonic time.
const RETENTION: Duration = Duration::from_secs(86400);
struct Receipt {
    fingerprint: [u8; 32],
    result: Value,
    observed: ClockObservation,
    execution_epoch: u64,
    /// Publication sequence; tells a live receipt from an earlier one under the same key.
    seq: u64,
}
/// The record key a staged effect publishes or removes.
enum Slot<'a> {
    /// Borrowed from the candidate: a point delete, or a put to a key that stays present
    /// until it is applied, so the table keeps its own key.
    Present(&'a [u8]),
    /// A copy the table takes ownership of on insert, or a range-deleted key.
    Owned(Vec<u8>),
}
impl Slot<'_> {
    fn key(&self) -> &[u8] {
        match self {
            Slot::Present(key) => key,
            Slot::Owned(key) => key,
        }
    }
}
/// One staged effect: namespace, key, and the value to publish (none removes).
type Effect<'a> = ([u8; 16], Slot<'a>, Option<Value>);
/// A scan candidate ordered by its raw key bytes alone; keys within a table are unique.
struct Row<'a>(&'a Vec<u8>, &'a Value);
impl PartialEq for Row<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for Row<'_> {}
impl PartialOrd for Row<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Row<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(other.0)
    }
}
/// A receipt in publication order, until it is a full retention period old.
#[derive(Clone, Copy)]
struct Aging {
    applied: Duration,
    key: ReceiptKey,
    seq: u64,
}
/// Aged receipts whose execution epoch was not yet fenced: writer -> epoch -> (operation, seq).
type Parked = HashMap<[u8; 16], HashMap<u64, Vec<([u8; 16], u64)>>>;
#[derive(Default)]
struct State {
    records: HashMap<[u8; 16], NamespaceRecords>,
    /// Receipt index by attempt identity: replay and conflict lookups are one probe.
    receipts: HashMap<ReceiptKey, Receipt>,
    /// Receipts younger than the retention period, oldest first (monotonic publication time).
    aging: VecDeque<Aging>,
    /// Old enough to collect but still replayable because their epoch is not retired.
    parked: Parked,
    next_seq: u64,
    #[cfg(test)]
    now: Option<u64>,
    #[cfg(test)]
    elapsed: Option<Duration>,
    /// Receipt entries examined or moved by collection, release and compaction.
    #[cfg(test)]
    receipt_visits: u64,
}
/// Ephemeral neutral primitive backend, with one serialization guard.
pub(crate) struct MemoryV4 {
    owner: Own,
    info: BackendInfo,
    budget: usize,
    started: Instant,
    state: RwLock<State>,
}
#[cfg(test)]
thread_local! {
    /// Test-only: the most candidate entries the last scan on this thread held at once.
    static SCAN_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
fn reserve<T>(n: usize) -> Result<Vec<T>, Failure> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Failure::Overloaded)?;
    Ok(v)
}
/// Per-commit staging that stays on the stack for the common small candidate.
type Staged<T> = smallvec::SmallVec<[T; 4]>;
fn staged<T>(n: usize) -> Result<Staged<T>, Failure> {
    let mut v = Staged::new();
    v.try_reserve_exact(n).map_err(|_| Failure::Overloaded)?;
    Ok(v)
}
fn bytes(source: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut v = reserve(source.len())?;
    v.extend_from_slice(source);
    Ok(v)
}
fn protected(source: &[u8], _own: &Own) -> Result<Value, Failure> {
    let mut value = zeroize::Zeroizing::new(Vec::new());
    let v = &mut *value;
    v.try_reserve_exact(source.len())
        .map_err(|_| Failure::Overloaded)?;
    v.extend_from_slice(source);
    Ok(Secret::held(std::mem::take(&mut *value)))
}
#[cfg(test)]
impl State {
    /// Slots held by receipt bookkeeping, whether occupied or not.
    fn receipt_slots(&self) -> usize {
        self.receipts.capacity()
            + self.aging.capacity()
            + self.parked.capacity()
            + self
                .parked
                .values()
                .flat_map(HashMap::values)
                .map(Vec::capacity)
                .sum::<usize>()
    }
}
impl State {
    fn get(&self, namespace: [u8; 16], key: &[u8]) -> Option<&Value> {
        self.records
            .get(&namespace)
            .and_then(|records| records.get(key))
    }
    fn generation(&self, namespace: [u8; 16], own: &Own) -> Result<u64, Failure> {
        match self.get(control::GENERATION_NAMESPACE.0, &namespace) {
            None => Ok(0),
            Some(v) => {
                let value = u64::from_le_bytes(
                    v.expose_own(own)
                        .as_slice()
                        .try_into()
                        .map_err(|_| Failure::Corrupt)?,
                );
                if value == 0 {
                    Err(Failure::Corrupt)
                } else {
                    Ok(value)
                }
            }
        }
    }
}
/// Physical state discovered while holding the same lock as every primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InspectedState {
    Empty,
    Current,
}

impl MemoryV4 {
    /// Exclusive access: every commit, and anything that must exclude all readers.
    fn guard(&self) -> Result<std::sync::RwLockWriteGuard<'_, State>, Failure> {
        self.state.write().map_err(|_| Failure::Unavailable)
    }
    /// Shared access for read-only primitives; commits still exclude every reader.
    fn shared(&self) -> Result<std::sync::RwLockReadGuard<'_, State>, Failure> {
        self.state.read().map_err(|_| Failure::Unavailable)
    }
    #[cfg(test)]
    fn inspect_now(&self) -> Result<InspectedState, Failure> {
        let state = self.shared()?;
        self.inspect_state(&state)
    }
    fn inspect_state(&self, state: &State) -> Result<InspectedState, Failure> {
        let empty = state.records.values().all(HashMap::is_empty) && state.slots.is_empty();
        if empty {
            return Ok(InspectedState::Empty);
        }
        let root = state
            .get(control::NAMESPACE.0, control::DATASET_KEY)
            .ok_or(Failure::Refused)?;
        let root =
            control::Dataset::decode(root.expose_own(&self.owner)).ok_or(Failure::Corrupt)?;
        if root.id != self.info.dataset || self.info.physical_version != PHYSICAL_VERSION {
            return Err(Failure::Corrupt);
        }
        Ok(InspectedState::Current)
    }
    fn source_identity(&self) -> lifecycle::SourceIdentity {
        let mut identity = [0u8; 64];
        identity[..16].copy_from_slice(b"busbar.memory.01");
        identity[16..32].copy_from_slice(&self.info.dataset.0);
        identity[32..48].copy_from_slice(&self.info.atomic_domain);
        identity[48..].copy_from_slice(&self.info.clock_authority);
        let layout = archive::digest(b"memory/physical2:records(namespace16,keybytes,valuebytes);slots(writer16,slot,seq,fingerprint32,verdict,observed)");
        lifecycle::SourceIdentity {
            native_anchor: archive::digest(&identity),
            dataset: self.info.dataset,
            format: None,
            catalogue_digest: layout,
            layout_digest: layout,
        }
    }
    fn connect_binding(&self, binding: Option<&lifecycle::OpenBinding>) -> Result<(), String> {
        let state = self.shared().map_err(|_| "memory state unavailable")?;
        let inspected = self
            .inspect_state(&state)
            .map_err(|_| "memory current selector invalid")?;
        let marker = || {
            state
                .get(lifecycle::ADMISSION_NAMESPACE, lifecycle::ADMISSION_KEY)
                .map(|value| value.expose_own(&self.owner))
        };
        let admitted = match (binding, inspected) {
            (None, InspectedState::Empty)
            | (Some(lifecycle::OpenBinding::Empty), InspectedState::Empty) => true,
            (None, InspectedState::Current) => marker().is_some(),
            (
                Some(lifecycle::OpenBinding::Current {
                    source,
                    admission_marker_digest,
                }),
                InspectedState::Current,
            ) => {
                source == &self.source_identity()
                    && marker()
                        .is_some_and(|value| archive::digest(value) == *admission_marker_digest)
            }
            _ => false,
        };
        admitted
            .then_some(())
            .ok_or_else(|| "memory prepared source changed or unsupported recovery".into())
    }
    fn bootstrap_now(
        &self,
        request: &lifecycle::Request<Own>,
    ) -> Result<lifecycle::Response<Own>, lifecycle::Error> {
        let lifecycle::Request::Inspect { bounds } = request else {
            return Err(lifecycle::Error::MissingCapability);
        };
        if bounds.items == 0
            || (bounds.bytes as usize) < std::mem::size_of::<lifecycle::Inspection<Own>>()
        {
            return Err(lifecycle::Error::Bounds);
        }
        let state = match self.state.try_write() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => return Err(lifecycle::Error::Busy),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(lifecycle::Error::Unavailable),
        };
        let inspected = self.inspect_state(&state).map_err(|error| match error {
            Failure::Refused => lifecycle::Error::UnsupportedFormat,
            Failure::Corrupt => lifecycle::Error::Corrupt,
            _ => lifecycle::Error::Unavailable,
        })?;
        let (state, source, admission_marker) = match inspected {
            InspectedState::Empty => (lifecycle::InspectionState::Empty, None, None),
            InspectedState::Current => {
                // Opaque core admission bytes: native inspection does not interpret their policy.
                let marker = state
                    .get(lifecycle::ADMISSION_NAMESPACE, lifecycle::ADMISSION_KEY)
                    .ok_or(lifecycle::Error::Corrupt)?;
                let marker = marker.expose_own(&self.owner);
                let owned = std::mem::size_of::<lifecycle::Inspection<Own>>()
                    .checked_add(std::mem::size_of::<lifecycle::SourceIdentity>())
                    .and_then(|size| size.checked_add(marker.len()))
                    .ok_or(lifecycle::Error::Bounds)?;
                if owned > bounds.bytes as usize {
                    return Err(lifecycle::Error::Bounds);
                }
                (
                    lifecycle::InspectionState::Current,
                    Some(self.source_identity()),
                    Some(
                        protected(marker, &self.owner)
                            .map_err(|_| lifecycle::Error::Unavailable)?,
                    ),
                )
            }
        };
        let mut capabilities = reserve(1).map_err(|_| lifecycle::Error::Unavailable)?;
        capabilities.push(lifecycle::NativeCapability::CurrentOpen);
        Ok(lifecycle::Response::Inspected(lifecycle::Inspection {
            state,
            source,
            admission_marker,
            catalogue: Vec::new(),
            capabilities,
        }))
    }
    fn observation(&self, s: &State) -> Result<ClockObservation, Failure> {
        #[cfg(test)]
        if let Some(now) = s.now {
            return Ok(ClockObservation {
                authority: self.info.clock_authority,
                unix_seconds: now,
            });
        }
        let _ = s;
        Ok(ClockObservation {
            authority: self.info.clock_authority,
            unix_seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Failure::Unavailable)?
                .as_secs(),
        })
    }
    fn dataset(&self, id: DatasetId) -> Result<(), Failure> {
        if id == self.info.dataset {
            Ok(())
        } else {
            Err(Failure::Refused)
        }
    }
    fn read_now(&self, r: &Read) -> Result<ReadResult<Own>, Failure> {
        self.dataset(r.dataset)?;
        let s = self.shared()?;
        let observed_at = self.observation(&s)?;
        if r.time.is_some_and(|t| !t.permits(observed_at.unix_seconds)) {
            return Ok(ReadResult::TimeGuardFailed { observed_at });
        }
        let mut values = reserve(r.addresses.len())?;
        for a in &r.addresses {
            values.push(
                s.get(a.namespace, &a.key)
                    .map(|v| protected(v.expose_own(&self.owner), &self.owner))
                    .transpose()?,
            );
        }
        Ok(ReadResult::Values {
            observed_at,
            values,
        })
    }
    fn scan_now(&self, r: &Scan) -> Result<Page<Own>, Failure> {
        self.dataset(r.dataset)?;
        if r.max_items == 0
            || r.max_bytes == 0
            || (!r.allow_change && r.after.is_some() && r.generation.is_none())
        {
            return Err(Failure::Refused);
        }
        let s = self.shared()?;
        let generation = s.generation(r.namespace.0, &self.owner)?;
        if !r.allow_change && r.generation.is_some_and(|g| g != generation) {
            return Err(Failure::StaleScan);
        }
        let records = s.records.get(&r.namespace.0);
        // Only the smallest `max_items + 1` matching keys can reach the page or decide `more`,
        // so keep exactly those in a bounded max-heap instead of sorting every match.
        let keep = records
            .map_or(0, HashMap::len)
            .min(r.max_items.saturating_add(1));
        let mut heap = std::collections::BinaryHeap::new();
        heap.try_reserve_exact(keep)
            .map_err(|_| Failure::Overloaded)?;
        if let Some(records) = records {
            for (key, value) in records {
                if key.starts_with(&r.prefix) && r.after.as_ref().is_none_or(|a| key > a) {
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
        #[cfg(test)]
        SCAN_HELD.with(|held| held.set(heap.capacity()));
        // Ascending, in the heap's own buffer.
        let matches = heap.into_sorted_vec();
        let mut rows = reserve(matches.len().min(r.max_items))?;
        let mut used = 0usize;
        let mut more = false;
        for Row(k, v) in matches {
            let size = k
                .len()
                .checked_add(v.expose_own(&self.owner).len())
                .ok_or(Failure::Overloaded)?;
            if rows.len() == r.max_items || size > r.max_bytes - used {
                more = true;
                break;
            }
            used += size;
            rows.push((
                Address {
                    namespace: r.namespace.0,
                    key: bytes(k)?,
                },
                protected(v.expose_own(&self.owner), &self.owner)?,
            ));
        }
        if more && rows.is_empty() {
            return Err(Failure::Refused);
        }
        let next = if more {
            Some(bytes(&rows.last().ok_or(Failure::Corrupt)?.0.key)?)
        } else {
            None
        };
        Ok(Page {
            generation,
            rows,
            next,
        })
    }
    /// The (writer, slot) row, reserved so recording it later cannot fail.
    fn slot_row(s: &mut State, writer: [u8; 16], slot: u32) -> Result<&mut SlotRow, Failure> {
        let index = slot as usize;
        if !s.slots.contains_key(&writer) {
            s.slots.try_reserve(1).map_err(|_| Failure::Overloaded)?;
            s.slots.insert(writer, Vec::new());
        }
        let rows = s.slots.get_mut(&writer).ok_or(Failure::Corrupt)?;
        if rows.len() <= index {
            rows.try_reserve(index + 1 - rows.len())
                .map_err(|_| Failure::Overloaded)?;
            rows.resize(index + 1, SlotRow::default());
        }
        Ok(&mut rows[index])
    }
    fn commit_now(
        &self,
        p: &PreparedCandidate<Own>,
        slot: CommitSlot,
    ) -> Result<Committed<Own>, Failure> {
        let c = p.candidate();
        let mut s = self.guard()?;
        self.dataset(c.id.dataset)?;
        let observed_at = self.observation(&s)?;
        let answer = |decision| {
            Ok(Committed {
                observed_at,
                decision,
            })
        };
        // Steps 1-3: the slot row precedes fences. A missing row is seq 0.
        if let Some(index) = slot.slot() {
            let row = s
                .slots
                .get(&c.id.writer)
                .and_then(|rows| rows.get(index as usize))
                .copied()
                .unwrap_or_default();
            if slot.seq() < row.seq {
                return answer(Decision::Stale);
            }
            if slot.seq() == row.seq {
                if row.fp != p.fingerprint() {
                    return answer(Decision::OpIdConflict);
                }
                let (decision, observed_at) = sdk_slot::SlotRow {
                    seq: row.seq,
                    fp: row.fp,
                    verdict: Verdict::from_u8(row.verdict)?,
                    observed: row.observed,
                }
                .replay(self.info.clock_authority);
                return Ok(Committed {
                    observed_at,
                    decision,
                });
            }
        }
        let fresh = s.records.is_empty()
            && s.slots.is_empty()
            && control::initialization(c, self.info.dataset);
        // Step 4: fence. A missing root or writer row is not admitted; nothing is written.
        if !fresh {
            let Some(root) = s.get(control::NAMESPACE.0, control::DATASET_KEY) else {
                return answer(Decision::Fenced);
            };
            let root =
                control::Dataset::decode(root.expose_own(&self.owner)).ok_or(Failure::Corrupt)?;
            if root.id != self.info.dataset {
                return Err(Failure::Corrupt);
            }
            let Some(writer) = s.get(control::NAMESPACE.0, &control::writer_key(c.id.writer))
            else {
                return answer(Decision::Fenced);
            };
            let writer =
                control::Writer::decode(writer.expose_own(&self.owner)).ok_or(Failure::Corrupt)?;
            if root.writer_epoch != c.id.writer_epoch || !writer.admits(c.id.execution_epoch) {
                return answer(Decision::Fenced);
            }
        }
        // Step 6 records every evaluated verdict, conflicts included.
        let record = |s: &mut State, verdict: u8| -> Result<(), Failure> {
            if let Some(index) = slot.slot() {
                *Self::slot_row(s, c.id.writer, index)? = SlotRow {
                    seq: slot.seq(),
                    fp: p.fingerprint(),
                    verdict,
                    observed: observed_at.unix_seconds,
                };
            }
            Ok(())
        };
        // Step 5: time guard, then predicates.
        if c.time.is_some_and(|t| !t.permits(observed_at.unix_seconds)) {
            record(&mut s, TIME_GUARD)?;
            return answer(Decision::TimeGuardFailed { observed_at });
        }
        for pred in &c.predicates {
            let old = s.get(pred.address.namespace, &pred.address.key);
            if !match (&pred.expected, old) {
                (ExpectedValue::Absent, None) => true,
                (ExpectedValue::Exact(a), Some(b)) => a == b,
                _ => false,
            } {
                record(&mut s, CONFLICT)?;
                return answer(Decision::ConditionConflict);
            }
        }
        let mut touches_control = false;
        for m in &c.mutations {
            let (ns, key, value) = match m {
                Mutation::Put { address, value } => {
                    (address.namespace, Some(&address.key), Some(value))
                }
                Mutation::Delete(a) => (a.namespace, Some(&a.key), None),
                Mutation::DeleteRange { namespace, .. } => (namespace.0, None, None),
            };
            if ns == control::GENERATION_NAMESPACE.0 {
                return Err(Failure::Refused);
            }
            touches_control |= ns == control::NAMESPACE.0;
            if ns == control::NAMESPACE.0 && !fresh {
                let key = key.ok_or(Failure::Refused)?;
                let value = value.ok_or(Failure::Refused)?;
                let known = control::Key::decode(key).ok_or(Failure::Refused)?;
                let old = s.get(ns, key);
                let explicit = c.predicates.iter().any(|p| {
                    p.address.namespace == ns
                        && p.address.key == *key
                        && match (&p.expected, old) {
                            (ExpectedValue::Absent, None) => true,
                            (ExpectedValue::Exact(a), Some(b)) => a == b,
                            _ => false,
                        }
                });
                if !explicit {
                    return Err(Failure::Refused);
                }
                control::replacement(
                    known,
                    self.info.dataset,
                    old.map(|v| v.expose_own(&self.owner).as_slice()),
                    value.expose_own(&self.owner),
                )?;
            }
        }
        // Everything that can allocate/fail is staged before the first effect.
        // A put to a key already present needs no key copy when nothing in this candidate can
        // remove a key before it is applied; a point delete needs no key copy at all.
        let removes = c
            .mutations
            .iter()
            .any(|m| !matches!(m, Mutation::Put { .. }));
        // Each mutated namespace with the number of new keys its puts may insert.
        let mut namespaces: Staged<([u8; 16], usize)> = staged(c.mutations.len())?;
        // Declared after `namespaces`: generation effects borrow its keys.
        let mut effects: Staged<Effect<'_>> = staged(c.mutations.len())?;
        for m in &c.mutations {
            let ns = match m {
                Mutation::Put { address, value } => {
                    let slot = if !removes && s.get(address.namespace, &address.key).is_some() {
                        Slot::Present(&address.key)
                    } else {
                        Slot::Owned(bytes(&address.key)?)
                    };
                    let inserts = usize::from(matches!(slot, Slot::Owned(_)));
                    effects.try_reserve(1).map_err(|_| Failure::Overloaded)?;
                    effects.push((
                        address.namespace,
                        slot,
                        Some(protected(value.expose_own(&self.owner), &self.owner)?),
                    ));
                    (address.namespace, inserts)
                }
                Mutation::Delete(a) => {
                    effects.try_reserve(1).map_err(|_| Failure::Overloaded)?;
                    effects.push((a.namespace, Slot::Present(&a.key), None));
                    (a.namespace, 0)
                }
                Mutation::DeleteRange {
                    namespace,
                    prefix,
                    exact_key_length,
                } => {
                    if let Some(records) = s.records.get(&namespace.0) {
                        for key in records.keys() {
                            if key.starts_with(prefix) && key.len() as u64 == *exact_key_length {
                                effects.try_reserve(1).map_err(|_| Failure::Overloaded)?;
                                effects.push((namespace.0, Slot::Owned(bytes(key)?), None));
                            }
                        }
                    }
                    (namespace.0, 0)
                }
            };
            namespaces.push(ns);
        }
        namespaces.sort_by_key(|(ns, _)| *ns);
        namespaces.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                kept.1 += later.1;
            }
            same
        });
        effects
            .try_reserve(namespaces.len())
            .map_err(|_| Failure::Overloaded)?;
        let mut generation_inserts = 0;
        for (ns, _) in &namespaces {
            let current = s.generation(*ns, &self.owner)?;
            let next = current.checked_add(1).ok_or(Failure::Refused)?;
            // A present generation record is nonzero; zero means the record is absent.
            let slot = if current == 0 {
                generation_inserts += 1;
                Slot::Owned(bytes(ns)?)
            } else {
                Slot::Present(ns)
            };
            effects.push((
                control::GENERATION_NAMESPACE.0,
                slot,
                Some(protected(&next.to_le_bytes(), &self.owner)?),
            ));
        }
        let result = protected(c.result.expose_own(&self.owner), &self.owner)?;
        let returned = protected(c.result.expose_own(&self.owner), &self.owner)?;
        let receipt = Receipt {
            fingerprint: p.fingerprint(),
            result,
            observed: observed_at,
            execution_epoch: c.id.execution_epoch,
            seq: s.next_seq,
        };
        // Writers whose fence this commit replaces; their parked receipts are rechecked.
        let mut fenced = Vec::new();
        if touches_control {
            fenced = reserve(c.mutations.len())?;
            for (ns, slot, _) in &effects {
                if *ns == control::NAMESPACE.0 {
                    if let Some(control::Key::Writer(writer)) = control::Key::decode(slot.key()) {
                        fenced.push(writer);
                    }
                }
            }
        }
        // Reserve existing tables for the keys puts insert and prepare new tables
        // without publishing any record, receipt, or new namespace yet.
        let mut new_namespaces = Vec::new();
        let inserting = namespaces
            .iter()
            .copied()
            .chain([(control::GENERATION_NAMESPACE.0, generation_inserts)])
            .filter(|(_, count)| *count > 0);
        for (ns, count) in inserting {
            if let Some(records) = s.records.get_mut(&ns) {
                records
                    .try_reserve(count)
                    .map_err(|_| Failure::Overloaded)?;
            } else {
                let mut records = HashMap::default();
                records
                    .try_reserve(count)
                    .map_err(|_| Failure::Overloaded)?;
                new_namespaces
                    .try_reserve(1)
                    .map_err(|_| Failure::Overloaded)?;
                new_namespaces.push((ns, records));
            }
        }
        s.records
            .try_reserve(new_namespaces.len())
            .map_err(|_| Failure::Overloaded)?;
        s.receipts.try_reserve(1).map_err(|_| Failure::Overloaded)?;
        s.aging.try_reserve(1).map_err(|_| Failure::Overloaded)?;
        // From here onward all operations are infallible and hold the same guard.
        for (ns, records) in new_namespaces {
            s.records.insert(ns, records);
        }
        for (ns, slot, value) in effects {
            match (slot, value) {
                (Slot::Owned(key), Some(value)) => {
                    s.records
                        .get_mut(&ns)
                        .expect("reserved mutation namespace")
                        .insert(key, value);
                }
                (Slot::Present(key), Some(value)) => {
                    *s.records
                        .get_mut(&ns)
                        .and_then(|records| records.get_mut(key))
                        .expect("present key with no removal in this candidate") = value;
                }
                (slot, None) => {
                    if let Some(records) = s.records.get_mut(&ns) {
                        records.remove(slot.key());
                    }
                }
            }
        }
        // Age from publication, after preparation and effects, never from a caller clock.
        let applied = self.elapsed(&s);
        s.aging.push_back(Aging {
            applied,
            key: receipt_key,
            seq: receipt.seq,
        });
        s.next_seq = s.next_seq.wrapping_add(1);
        s.receipts.insert(receipt_key, receipt);
        for writer in fenced {
            self.release_parked(&mut s, writer);
        }
        self.collect_receipts(&mut s);
        answer(Decision::Applied(returned))
    }
    /// The writer's durable retired floor, if its fence record is present and valid.
    fn retired_floor(
        &self,
        records: &HashMap<[u8; 16], NamespaceRecords>,
        writer: [u8; 16],
    ) -> Option<u64> {
        let key = control::writer_key(writer);
        records
            .get(&control::NAMESPACE.0)
            .and_then(|rows| rows.get(key.as_slice()))
            .and_then(|v| control::Writer::decode(v.expose_own(&self.owner)))
            .map(|w| w.retired_through)
    }
    /// Collect receipts that are a full retention period old and whose execution epoch is
    /// retired; set aside old ones whose epoch is still live. Only the oldest queue entries are
    /// examined, so a commit pays for what has expired, never for what is retained.
    fn collect_receipts(&self, s: &mut State) {
        let elapsed = self.elapsed(s);
        let mut popped = false;
        while let Some(&Aging { applied, key, seq }) = s.aging.front() {
            #[cfg(test)]
            {
                s.receipt_visits += 1;
            }
            if elapsed.saturating_sub(applied) < RETENTION {
                break;
            }
            if let Some(epoch) = s
                .receipts
                .get(&key)
                .filter(|r| r.seq == seq)
                .map(|r| r.execution_epoch)
            {
                if self
                    .retired_floor(&s.records, key.0)
                    .is_some_and(|floor| epoch <= floor)
                {
                    s.receipts.remove(&key);
                } else if s.park(key, epoch, seq).is_err() {
                    // Without room to set it aside it stays queued: retained, never lost.
                    break;
                }
            }
            s.aging.pop_front();
            popped = true;
        }
        if popped {
            s.compact();
        }
    }
    /// Collect a writer's set-aside receipts that its new fence now covers.
    fn release_parked(&self, s: &mut State, writer: [u8; 16]) {
        let Some(floor) = self.retired_floor(&s.records, writer) else {
            return;
        };
        let State {
            receipts,
            parked,
            #[cfg(test)]
            receipt_visits,
            ..
        } = s;
        let Some(epochs) = parked.get_mut(&writer) else {
            return;
        };
        epochs.retain(|epoch, ops| {
            #[cfg(test)]
            {
                *receipt_visits += 1;
            }
            if *epoch > floor {
                return true;
            }
            for &(operation, seq) in ops.iter() {
                #[cfg(test)]
                {
                    *receipt_visits += 1;
                }
                let key = (writer, operation);
                if receipts.get(&key).is_some_and(|r| r.seq == seq) {
                    receipts.remove(&key);
                }
            }
            false
        });
        if epochs.is_empty() {
            parked.remove(&writer);
        }
        s.compact();
    }
}
impl State {
    fn park(&mut self, key: ReceiptKey, epoch: u64, seq: u64) -> Result<(), Failure> {
        let full = |_| Failure::Overloaded;
        if !self.parked.contains_key(&key.0) {
            self.parked.try_reserve(1).map_err(full)?;
        }
        let epochs = self.parked.entry(key.0).or_default();
        if !epochs.contains_key(&epoch) {
            epochs.try_reserve(1).map_err(full)?;
        }
        let ops = epochs.entry(epoch).or_default();
        ops.try_reserve(1).map_err(full)?;
        ops.push((key.1, seq));
        Ok(())
    }
    /// Return the slots of collected receipts once occupancy falls to a quarter. Rebuilding is
    /// fallible and amortized over the removals that made it worthwhile; on failure it waits.
    fn count_moved(&mut self, _moved: usize) {
        #[cfg(test)]
        {
            self.receipt_visits += _moved as u64;
        }
    }
    fn compact(&mut self) {
        const FLOOR: usize = 64;
        if self.receipts.capacity() > FLOOR && self.receipts.len() <= self.receipts.capacity() / 4 {
            let mut fresh = HashMap::default();
            if fresh.try_reserve(self.receipts.len()).is_ok() {
                self.count_moved(self.receipts.len());
                fresh.extend(self.receipts.drain());
                self.receipts = fresh;
            }
        }
        if self.aging.capacity() > FLOOR && self.aging.len() <= self.aging.capacity() / 4 {
            let mut fresh = VecDeque::new();
            if fresh.try_reserve_exact(self.aging.len()).is_ok() {
                self.count_moved(self.aging.len());
                fresh.extend(self.aging.drain(..));
                self.aging = fresh;
            }
        }
        if self.parked.capacity() > FLOOR && self.parked.len() <= self.parked.capacity() / 4 {
            let mut fresh = HashMap::default();
            if fresh.try_reserve(self.parked.len()).is_ok() {
                self.count_moved(self.parked.len());
                fresh.extend(self.parked.drain());
                self.parked = fresh;
            }
        }
    }
}
fn settings(input: &[u8]) -> Result<usize, String> {
    if input.trim_ascii().is_empty() {
        return Ok(usize::MAX);
    }
    let value: serde_json::Value =
        serde_json::from_slice(input).map_err(|e| format!("invalid memory plugin config: {e}"))?;
    if value.is_null() {
        return Ok(usize::MAX);
    }
    let map = value.as_object().ok_or_else(|| {
        let got = match &value {
            serde_json::Value::Bool(_) => "a boolean",
            serde_json::Value::Number(_) => "a number",
            serde_json::Value::String(_) => "a string",
            _ => "an array",
        };
        format!("invalid memory plugin config: expected a JSON object, got {got}")
    })?;
    if let Some(key) = map.keys().find(|key| key.as_str() != "input_budget_bytes") {
        return Err(format!(
            "invalid memory plugin config: unknown setting `{key}` (accepted: input_budget_bytes)"
        ));
    }
    match map.get("input_budget_bytes") {
        None => Ok(usize::MAX),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| "input_budget_bytes must be a positive usize".into()),
    }
}
fn identity() -> Result<[u8; 16], String> {
    loop {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| "OS entropy unavailable")?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}
impl Backend for MemoryV4 {
    type Owner = Own;
    fn owner(&self) -> &Own {
        &self.owner
    }
    fn input_budget(&self) -> usize {
        self.budget
    }
    fn validate(input: &[u8]) -> Result<(), String> {
        settings(input).map(drop)
    }
    fn open(
        input: &[u8],
        _: &[&[u8]],
        _: Option<Host<busbar_contract::plugin::markers::StoreKind>>,
    ) -> Result<Self, String> {
        Ok(Self {
            owner: Own::here(),
            budget: settings(input)?,
            info: BackendInfo {
                dataset: DatasetId(identity()?),
                atomic_domain: identity()?,
                clock_authority: identity()?,
                physical_version: PHYSICAL_VERSION,
                durability: Durability::Ephemeral,
            },
            started: Instant::now(),
            state: RwLock::new(State::default()),
        })
    }
    fn bootstrap(
        &self,
        _: &mut Op<'_>,
        request: &lifecycle::Request<Own>,
    ) -> Step<Result<lifecycle::Response<Own>, lifecycle::Error>> {
        Step::Ready(self.bootstrap_now(request))
    }
    fn connect(&self, _: &mut Op<'_>) -> Step<Result<(), String>> {
        Step::Ready(self.connect_binding(None))
    }
    fn connect_prepared(
        &self,
        _: &mut Op<'_>,
        binding: &lifecycle::OpenBinding,
    ) -> Step<Result<(), String>> {
        Step::Ready(self.connect_binding(Some(binding)))
    }
    fn info(&self) -> BackendInfo {
        self.info
    }
    fn read(&self, _: &mut Op<'_>, r: &Read) -> Step<Result<ReadResult<Own>, Failure>> {
        Step::Ready(self.read_now(r))
    }
    fn scan(&self, _: &mut Op<'_>, r: &Scan) -> Step<Result<Page<Own>, Failure>> {
        Step::Ready(self.scan_now(r))
    }
    fn commit(
        &self,
        _: &mut Op<'_>,
        r: &PreparedCandidate<Own>,
        slot: CommitSlot,
    ) -> Step<Result<Committed<Own>, Failure>> {
        Step::Ready(self.commit_now(r, slot))
    }
    fn clock(&self, _: &mut Op<'_>, dataset: DatasetId) -> Step<Result<ClockObservation, Failure>> {
        Step::Ready(
            self.dataset(dataset)
                .and_then(|()| self.shared().and_then(|s| self.observation(&s))),
        )
    }
}
#[cfg(test)]
#[path = "tests/v4_tests.rs"]
mod tests;
