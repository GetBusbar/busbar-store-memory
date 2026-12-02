// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EPHEMERAL IN-MEMORY STORE for busbar's `kind: store` plugin family, on the MIN-3 SDK
//! (`busbar-plugin-sdk`). Every instance owns a fresh dataset; domain records, arithmetic, claims, credentials and
//! retention belong to core. This crate is the LOGIC and its header ([`PLUGIN`], from `plugin!`); the dropped-in
//! `cdylib` is the sibling `busbar-store-memory-plugin` crate, which exports the same header as `busbar_plugin`
//! (`export!`).

// The request path: the kind impl (`read`, `scan`, `commit`, `clock`, `info`) and the engine it calls per request.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod door;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod engine;
// Off the request path: the settings bag `open` and `check` settle, once per load.
mod migrate;

pub use door::{MemoryStore, PLUGIN};

#[cfg(test)]
#[path = "tests/engine_tests.rs"]
mod engine_tests;
#[cfg(test)]
#[path = "tests/r0_rows.rs"]
mod r0_rows;
#[cfg(test)]
#[path = "tests/settings_schema_tests.rs"]
mod settings_schema_tests;
