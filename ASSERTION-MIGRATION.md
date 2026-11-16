# Test ledger: the MIN-3 port

The 1.5.x tests drove this plugin through the old loader dispatcher (`Frame`, `Plugin::call`, `load_dropped`,
the typed `Backend`), the Statement rendering and the contract's door macros. MIN-3 removes all of that surface;
a test now reaches the plugin only through `busbar-plugin-test` (rule 1b, no `unsafe`, R131 in
`tests/abi_scan.rs`), or, for the store's own logic, through the engine with no host at all.

| Old test or file | Disposition |
|---|---|
| `src/tests/v4_tests.rs` (slot, predicate, time, scan, range, generation cases) | `src/tests/engine_tests.rs`: replay/OPID_CONFLICT/STALE (8.1, 8.3, recorded TIME_GUARD_FAILED replay), slot bounds Refused (8.9), self-fenced, fences FENCED with no slot row (C2, C3, C3b), time before predicates, prestate predicates, put-then-delete (C20), exact-length ranges, generation bump per mutated namespace and generation conditions (C17), G1 closure of one writer's rows, slot rows never in the records home, every G2 decode shape, read order and guard, scan order/cursor/stale/byte budget/bounded page vs full sort, `info` and `clock` authority |
| `v4_tests.rs`: control-record cases (`initialization_*`, `control_puts_*`, `authority_never_grants_*`, `closing_a_writer_*`, `present_corrupt_authority_*`, `fresh_requires_completely_empty_*`) | dropped with reason: the store no longer decodes, judges or proves any control record (STORE-TRANSACTIONS §2.5 "the store decodes no record and knows no writer, epoch, closure or upgrade"); core fences with FENCE/PREDICATE records, which the fence and predicate cases above exercise generically |
| `v4_tests.rs`: `lifecycle_inspection_*`, `primitive_trait_entrypoints_*`, `physical_version_is_two_*` | dropped with reason: `bootstrap`/`connect`/prepared inspection and the receipt-era refusal no longer exist (no `migrate` method; the memory store holds nothing across a process, so there is nothing older to refuse; C21 is the disk stores' case). `info` reports `physical_version` 3 and is asserted in `info_states_an_ephemeral_dataset_*` |
| `v4_tests.rs`: `scan_page_holds_entries_bounded_by_the_page_*` (the `SCAN_HELD` capacity probe) | dropped with reason: it measured a private heap capacity; the behaviour it protected is `bounded_page_selection_matches_a_full_sort_on_every_page` |
| `src/tests/migration_tests.rs`, `migrate_tests.rs` (`Migrate::migrate(settings, from)`) | `src/tests/migrate_tests.rs` over `settle`: the bag rule (every 1.5.5 key dropped, one line each, no value disclosed), canonical = fixed point, bad bags refused R_CONFIG. There is no `from` version any more (round 31): the store keys on the bag's own shape |
| `src/tests/settings_schema_tests.rs`, `tests/settings_schema.rs` (Statement carries the schema) | `src/tests/settings_schema_tests.rs`: the schema and `open` give one verdict, and the schema accepts every older bag `open` accepts (round 31). The Statement carrier test is dropped: there is no Statement, D_SCHEMA is one describe item the suites read |
| `tests/plugin/conformance.rs` (linked and dropped-in transcripts equal) | `store-memory-plugin/tests/conformance.rs`: `suites::store` runs the linked static and, with `BUSBAR_PLUGIN_CDYLIB`, the release cdylib through admit |
| `tests/plugin/migrate.rs`, `both_config_names_register_*` | `conformance.rs`: `suites::migrate` cases; the two config names are C-ALIAS (`former_names: "memory"`) |
| `tests/plugin/loader_metadata.rs` | `suites::store` C-STORE-INFO: `info` answers DUR_EPHEMERAL exactly when `FB_EPHEMERAL` is declared, and READ_DONE/COMMITTED/CLOCK authority equals the `info` authority |
| `tests/plugin/refusals.rs`, `loader_refusals.rs`, `support/host_connections.rs` | dropped with reason: they restated a `Mutant` door's ABI, layout, Statement and need metadata and probed host connections from inside a crossing. The kind, ABI and layout refusals are the loader's `admit` suite (W1-L1) over any plugin, the store never NEEDs (so there is no connection to probe), and the one-close-after-failed-ready case is the SDK's C-CLOSE-PARKED |
| `tests/plugin/conformance_preopen.rs`, `loader_store_acceptance.rs` | dropped with reason: the pre-open inspection and `DoorPersistenceAxis` seams are deleted with the door |
| `tests/plugin/kernel_startup_kit.rs` | dropped here, owed at W2-SW-STORE: the kernel's `store_kit` needs epoch rows (STORE-TRANSACTIONS §10 step 2), so it gates at that re-pin, not in this port |
| `store-memory/tests/root/*` (`linked_products.rs`: a store row by door function or macro door; the built-in store as a linked row of the store axis) | dropped with reason: there is no door function, macro door or `linked::STORE` tuple any more. The linked row is `&PLUGIN`, and "boots as the default absent store" is C-ABSENT-STORE (core's suite, selected by `FB_EPHEMERAL`) |
| `store-memory/declares.json` | untouched: inert in this repo (the stamp carries kind and ABI now) |

Nothing here was run locally (no builds on the Mac); CI runs it.
