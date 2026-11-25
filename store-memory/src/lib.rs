// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EPHEMERAL IN-MEMORY STORE for busbar's `kind: store` plugin family, on the MIN-3 SDK
//! (`busbar-plugin-abi`). Every instance owns a fresh dataset; domain records, arithmetic, claims, credentials and
//! retention belong to core. This crate is the LOGIC and its header ([`PLUGIN`], from `plugin!`); the dropped-in
//! `cdylib` is the sibling `busbar-store-memory-plugin` crate, which exports the same header as `busbar_plugin`
//! (`export!`).

#![forbid(unsafe_code)]

mod door;
mod engine;
mod migrate;

pub use door::{MemoryStore, PLUGIN};

#[cfg(test)]
#[path = "tests/crash_tests.rs"]
mod crash_tests;
#[cfg(test)]
#[path = "tests/engine_tests.rs"]
mod engine_tests;
#[cfg(test)]
#[path = "tests/r0_rows.rs"]
mod r0_rows;
#[cfg(test)]
#[path = "tests/settings_schema_tests.rs"]
mod settings_schema_tests;
