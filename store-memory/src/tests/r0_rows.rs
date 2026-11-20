// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OP-S1..S3 (ARCH X08) for the memory store: a 1.5.5 memory store kept nothing past its process, so an upgrade
//! finds no legacy table to copy and the store hands core no R0 row of any kind (legacy row, head or SUMMARY). A row
//! it wrote would be invented, and an exact count (money) of what 1.5.5 held is zero rows. Its data step is the
//! settings bag rule alone (`migrate.rs`).

/// No source file of the store writes the R0 import namespace or names an R0 tag: the legacy row count it
/// hands core is exactly zero, and SUMMARY is never written because there is no 1.5.5 data to summarise.
#[test]
fn r0_rows_none_for_a_store_that_kept_no_data() {
    for (file, source) in [
        ("door.rs", include_str!("../door.rs")),
        ("engine.rs", include_str!("../engine.rs")),
        ("migrate.rs", include_str!("../migrate.rs")),
        ("lib.rs", include_str!("../lib.rs")),
    ] {
        for word in ["IMPORT_NS", "R0_", "busbar.import.r0"] {
            assert!(
                !source.contains(word),
                "{file} names `{word}`: the memory store has no 1.5.5 data to import"
            );
        }
    }
}
