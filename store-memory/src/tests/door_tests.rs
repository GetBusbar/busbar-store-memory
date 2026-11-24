// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The identities `open` draws: never all zero, and a source that only answers zeros fails the open
//! instead of hanging it.

use super::*;

#[test]
fn an_all_zero_draw_is_drawn_again() {
    let mut draws = [[0u8; 16], [0; 16], [3; 16]].into_iter();
    assert_eq!(
        nonzero(|| Ok(draws.next().expect("a draw"))).ok(),
        Some([3; 16])
    );
}

#[test]
fn a_source_of_only_zeros_fails_the_open_instead_of_spinning() {
    let mut taken = 0;
    let got = nonzero(|| {
        taken += 1;
        Ok([0; 16])
    });
    assert!(
        got.is_err(),
        "a broken source is a failure, not a zero identity"
    );
    assert_eq!(taken, IDENTITY_DRAWS, "the draws are bounded");
}
