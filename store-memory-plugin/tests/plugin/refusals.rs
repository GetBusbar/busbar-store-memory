// SPDX-License-Identifier: Apache-2.0
//! Malformed admissions made by changing only metadata on this real memory product, through the
//! safe test host: a forged door is a `Mutant` of the real door (SDK-SAFE-TEST-HOST §3.4), admitted
//! by `Image`, and every refusal is the loader's own. The cases of loader_refusals.rs that the
//! host can state, with their assertions unchanged; loader_refusals.rs keeps the rest (main.rs).
use crate::support;
use busbar_contract::abi::mechanism::door::DoorParts;
use busbar_contract::abi::mechanism::KindCode;
use busbar_plugin_test::{
    rendering_of, Auth, Export, Hook, Image, LoadError, Mutant, Plane, Refused, Secret,
    StoreV4 as Store, Transport,
};
use busbar_store_memory::MACRO_DOOR;

#[derive(Clone, Copy)]
enum Door {
    Linked,
    Dropped,
}

/// The real door as the raw loader admitted it (`LinkedRow::of_macro(MACRO_DOOR)`): linked, its
/// Statement and its door as they are (`Mutant::of` changes nothing), or dropped (this package's
/// cdylib, stating that Statement); loaded and opened as kind `$k`.
macro_rules! load {
    ($k:ty, $door:expr) => {
        support::host()
            .open(
                match $door {
                    Door::Linked => Image::<$k>::mutant_as(
                        Mutant::of(MACRO_DOOR.door_fn()),
                        MACRO_DOOR.door_fn(),
                    ),
                    Door::Dropped => Image::<$k>::cdylib(support::LIB, MACRO_DOOR.door_fn()),
                },
                "memory-refusal",
                b"{}",
            )
            .map(drop)
    };
}

/// The loader's refusal of `img` as a store.
fn refused(img: Image<Store>) -> LoadError {
    match support::host().open(img, "memory-refusal", b"{}").map(drop) {
        Err(Refused::Load(err)) => err,
        other => panic!("refused at load, not {other:?}"),
    }
}

fn real() -> DoorParts {
    busbar_store_memory::door().parts()
}

/// The ABI-version and layout cases of loader_refusals.rs's
/// `incompatible_abi_layout_and_statement_metadata_are_refused`; its restated-version case needs a
/// rendering of a `Mutant` and a linked door stating a foreign Statement, which the host does not
/// serve yet (main.rs).
#[test]
fn incompatible_abi_and_layout_metadata_are_refused() {
    let honest = rendering_of(MACRO_DOOR.door_fn()).unwrap();
    for by in [Door::Linked, Door::Dropped] {
        load!(Store, by).expect("honest memory loads");
    }
    let host = KindCode::Store.abi_version();
    assert_eq!(real().kind_abi, host);
    for abi in [host + 1, host.wrapping_sub(1)] {
        let want = LoadError::KindAbi {
            kind: KindCode::Store,
            door: abi,
            host,
        };
        let err = refused(Image::mutant(
            Mutant::of(busbar_store_memory::door).kind_abi(abi),
        ));
        assert_eq!(err, want);
        assert!(err.to_string().contains("rebuild"));
        let mut stated = honest.clone();
        let at = busbar_contract::abi::mechanism::rendering::RENDERING_MAGIC.len() + 8;
        stated[at..at + 4].copy_from_slice(&abi.to_le_bytes());
        assert_eq!(
            refused(Image::cdylib_stated(&support::artifact(), &stated)),
            LoadError::ManifestKindAbi { stated: abi, host }
        );
    }
    let host = KindCode::Store.layout_fingerprint();
    assert_eq!(real().layout, host);
    for layout in [host ^ 1, 0] {
        let malformed = Mutant::of(busbar_store_memory::door).layout(layout);
        let err = refused(Image::mutant(malformed));
        let LoadError::KindLayout {
            kind,
            stated,
            host: read,
            ..
        } = &err
        else {
            panic!("{err:?}")
        };
        assert_eq!((*kind, *stated, *read), (KindCode::Store, layout, host));
        assert!(err
            .to_string()
            .contains("rebuild against this busbar-contract"));
        assert_eq!(
            refused(Image::mutant_as(malformed, busbar_store_memory::door)),
            err
        );
    }
}

macro_rules! wrong_kind {
    ($k:ty, $want:expr) => {
        for by in [Door::Linked, Door::Dropped] {
            assert_eq!(
                load!($k, by).unwrap_err(),
                Refused::Load(LoadError::ManifestKind {
                    stated: KindCode::Store,
                    want: $want
                })
            );
        }
    };
}
#[test]
fn the_real_store_refuses_every_other_kind_through_both_doors() {
    wrong_kind!(Auth, KindCode::Auth);
    wrong_kind!(Secret, KindCode::Secret);
    wrong_kind!(Hook, KindCode::Hook);
    wrong_kind!(Export, KindCode::Export);
    wrong_kind!(Plane, KindCode::Plane);
    wrong_kind!(Transport, KindCode::Transport);
}
