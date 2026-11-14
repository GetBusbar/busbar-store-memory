// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The in-memory store packaged as a droppable `cdylib` exporting `busbar_plugin_door`.

#![deny(unsafe_code)]

pub use busbar_store_memory::{door, linked, MACRO_DOOR};

/// The exported door: the macro's `#[unsafe(no_mangle)]` symbol is an exemption.
#[expect(
    unsafe_code,
    reason = "boot: the export macro's `#[unsafe(no_mangle)]` symbol is the one unsafe exemption"
)]
// busbar:request-path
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
mod exported {
    busbar_contract::export_door!(busbar_store_memory::door);
}
