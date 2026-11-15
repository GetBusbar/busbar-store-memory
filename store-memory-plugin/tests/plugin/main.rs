// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The memory plugin's product tests, in one test binary so the shared `support` module is
//! compiled once and every helper in it is used by some suite. They load and drive the plugin
//! through the safe test host (`busbar_plugin_test`) only.
mod conformance;
mod loader_metadata;
mod refusals;
mod support;

// LEFT OUT of this binary until the SDK row each needs exists (SDK-SAFE-TEST-HOST §3.4: a test is
// never hacked around a missing row). Each file is kept as it was, not compiled: its raw loader
// and kernel dev-dependencies are gone. R131 (tests/abi_scan.rs) still reads every one of them.
// - kernel_startup_kit.rs: the kernel's store kit (`store_kit::run`, STORE-STARTUP-KIT) through
//   the facade, over a `Host::store` dataset.
// - loader_store_acceptance.rs: the composition-root axis (`store_v4::DoorPersistenceAxis` over
//   `StoreDoor::Linked`) through the facade.
// - migration.rs: MIGRATE through the host (`dispatch::migrate::{migrate_door, migrate_library}`
//   on an `Image`) and a `LinkedRow::of_macro` Statement view.
// - conformance_preopen.rs: a store image bound as `store_v4::LoadedPrepared` before OPEN.
// - loader_refusals.rs (+ support/host_connections.rs): a rendering of a `Mutant` and an image
//   of a linked door stating a foreign Statement (the restated-version case; its ABI and layout
//   cases are ported in refusals.rs); a `Recorder` row over CLOSE plus the instance's crossing
//   probe (`failed_ready_closes_the_real_opened_store_once`); a `Mutant` restating a need and
//   its TICK, a `ConnTable::Host` the host binds, and host connection-service calls from inside a
//   crossing (`actual_memory_contexts_refuse_undeclared_needs_and_foreign_connections`). Its
//   `the_real_store_refuses_every_other_kind_through_both_doors` is ported in refusals.rs.
