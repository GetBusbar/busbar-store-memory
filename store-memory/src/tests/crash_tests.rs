// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17's crash case (`conformance::interrupted_commit_is_all_or_nothing`, designer M17-ATOMIC-FACT binding 1)
//! through this store's native subject: the admitted store, opened through core's real store adapter, with the
//! engine's own cut armed for the next commit. `FB_ATOMIC_COMMIT` is stated only because this case is green.
//!
//! What a cut of the memory store is: `Engine::commit` makes its writes under the one mutex that covers every
//! namespace, after every judgement and every reservation, and nothing it does there can fail. No other entry sees
//! the state between two of those writes, and nothing but the death of the process can stop the commit between
//! them; the process's death takes the whole dataset with it (`FB_EPHEMERAL`). So the locked section is the store's
//! one native write: the cut points are before it (nothing applied) and after it (all applied, the answer lost).

use busbar_plugin_test::store::conformance::{self as sdk, Subject};
use busbar_plugin_test::store::{PersistenceBackend, StoreCase, StoreHandle, StoreHarness};
use busbar_plugin_test::FakeNeeds;

/// The opened store as the crash case's subject.
struct Native(StoreHandle);

impl Subject for Native {
    fn backend(&self) -> &dyn PersistenceBackend {
        &*self.0.backend
    }
    fn slot_rows(&self, _writer: [u8; 16]) -> usize {
        unreachable!("the crash case counts no slot rows")
    }
    fn counts_slot_rows(&self) -> bool {
        false
    }
    fn jump_clock(&self, _seconds: u64) -> bool {
        false
    }
    /// Arms the engine's own cut for this dataset's next commit. The restart is the same instance: an in-process
    /// cut leaves the dataset in the process, which is the only place an ephemeral store's data lives.
    fn interrupt_next_commit(&self, writes: usize) -> bool {
        crate::engine::cut::arm(self.0.backend.info().dataset.0, writes);
        true
    }
}

/// Every cut point of one commit is tried: before the locked section and after it, then the commit that runs
/// whole. A subject that cannot cut answers 0 cut points, which a store released with the bit must not.
#[test]
fn a_commit_cut_at_any_native_write_leaves_all_of_it_or_none() {
    let host =
        StoreHarness::admit(&crate::PLUGIN, FakeNeeds::new()).expect("the store image admits");
    let subject = Native(
        host.open(&StoreCase::new("native-crash", b"{}".to_vec()))
            .expect("the store opens"),
    );
    let cuts = host.block_on(sdk::interrupted_commit_is_all_or_nothing(&subject));
    assert_eq!(
        cuts, 3,
        "the crash case cut the commit before and after its one native write, then let it finish (cut points + 1)"
    );
}
