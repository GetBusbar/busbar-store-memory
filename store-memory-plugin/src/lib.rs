// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The in-memory store as a droppable `kind: store` plugin: the logic crate's `MemoryStore` re-exported, and its header
//! (`busbar_store_memory::PLUGIN`) exported as this image's ONE symbol, `busbar_plugin` (`export!`). The logic
//! crate forbids `unsafe` and exports nothing, so a build that links it carries no symbol.
//!
//! This crate is `forbid(unsafe_code)`: `export!`'s `#[unsafe(no_mangle)]` is the one reviewed `unsafe` token a
//! plugin's cdylib cannot avoid (UNSAFE-MIN r3.1 §4.2), written inside the SDK's macro, whose expansion rustc does
//! not count against this crate, so no module needs an exemption (LR-168). This crate holds no `unsafe`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_store_memory::{MemoryStore, PLUGIN};

// The exported header, behind `dropped-in` (the cdylib image only): a build that links this crate as a row
// registers `&PLUGIN` and carries no symbol (compiled in = dropped in, one table). `export!` is busbar-ffi's
// one macro; its single `#[unsafe(no_mangle)]` is the reviewed exemption (UNSAFE-MIN section 4.2), expanded
// from the SDK's macro, so this crate writes no `unsafe` and forbids it.
#[cfg(feature = "dropped-in")]
mod export {
    busbar_plugin_sdk::export!(busbar_store_memory::PLUGIN);
}
