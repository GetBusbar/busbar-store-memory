// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual memory store:
//! Startup conformance from the pinned core, run against this store through its linked door.
use crate::support;
use busbar_contract::persistence::PersistenceBackend;
use busbar_kernel::persistence::store_kit::{self, Fixture};
use std::sync::Arc;

/// Each opened instance is one dataset, so a second process on it shares the instance.
struct Memory;

#[async_trait::async_trait]
impl Fixture for Memory {
    type Dataset = Arc<dyn PersistenceBackend>;
    async fn fresh(&self) -> Self::Dataset {
        Arc::new(support::open(false).await)
    }
    async fn open(&self, dataset: &Self::Dataset) -> Arc<dyn PersistenceBackend> {
        Arc::clone(dataset)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_startup_kit() {
    store_kit::run(&Memory).await
}
