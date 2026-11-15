// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LEFT OUT of the test binary (not compiled; see main.rs) until the safe test host serves the
//! row it needs: a store image bound as the loader's `store_v4::LoadedPrepared` before OPEN
//! (`Host::prepared(img, name, settings, limits)` beside `Host::store`). The case is moved here
//! from conformance.rs unchanged; `support::prepare` was the raw-loader helper deleted with the
//! `busbar-plugin-loader` dev-dependency (`LoadedPrepared::new(load_linked / load_dropped, ..)`).
use crate::conformance::bootstrap;
use crate::support;
use busbar_contract::persistence::*;
use std::sync::Arc;

#[test]
fn linked_and_dropped_preopen_inspection_adopts_the_retained_empty_session() {
    use busbar_contract::persistence::lifecycle::{self, PreparedStore};
    support::block(async {
        for dropped in [false, true] {
            let prepared = support::prepare(dropped);
            assert_eq!(prepared.phase(), lifecycle::Phase::Bound);
            assert!(matches!(prepared.serving(), Err(lifecycle::Error::Pending)));
            assert!(matches!(
                prepared.open(lifecycle::OpenBinding::Empty).await,
                Err(lifecycle::Error::Refused)
            ));
            let inspection = prepared
                .bootstrap(Arc::new(lifecycle::Request::Inspect {
                    bounds: lifecycle::Bounds {
                        items: 16,
                        bytes: 4096,
                    },
                }))
                .await
                .unwrap();
            let lifecycle::Response::Inspected(inspection) = inspection.as_ref() else {
                panic!("native inspection")
            };
            assert_eq!(inspection.state, lifecycle::InspectionState::Empty);
            assert!(inspection.source.is_none());
            assert!(inspection.admission_marker.is_none());
            assert_eq!(
                inspection.capabilities,
                vec![lifecycle::NativeCapability::CurrentOpen]
            );
            assert_eq!(prepared.phase(), lifecycle::Phase::Prepared);
            let backend = prepared.open(lifecycle::OpenBinding::Empty).await.unwrap();
            assert_eq!(prepared.phase(), lifecycle::Phase::Open);
            assert!(Arc::ptr_eq(&backend, &prepared.serving().unwrap()));
            assert_eq!(backend.info().durability, Durability::Ephemeral);
            bootstrap(backend.as_ref()).await;
        }
    });
}
