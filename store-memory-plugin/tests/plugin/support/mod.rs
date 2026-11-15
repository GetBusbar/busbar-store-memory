// SPDX-License-Identifier: Apache-2.0
//! The memory door through the safe test host (`busbar_plugin_test`): linked, or as this
//! package's own cdylib, bound to a real dispatcher and opened as the loader's typed store.
use busbar_contract::persistence::PersistenceBackend;
use busbar_plugin_test::{ConnTable, Host, Image, StoreV4};

/// This package's library (`busbar-store-memory-plugin`), which `Image::cdylib` locates.
pub const LIB: &str = "busbar_store_memory_plugin";

/// The cdylib's path, for an image that states another Statement than its linked twin.
pub fn artifact() -> std::path::PathBuf {
    let path = std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let executable = std::env::current_exe().expect("test executable");
            executable
                .parent()
                .and_then(|path| path.parent())
                .expect("profile directory")
                .join(format!(
                    "{}busbar_store_memory_plugin{}",
                    std::env::consts::DLL_PREFIX,
                    std::env::consts::DLL_SUFFIX
                ))
        });
    assert!(path.is_absolute(), "BUSBAR_PLUGIN_CDYLIB must be absolute");
    assert!(
        path.is_file(),
        "actual cdylib missing: {}; build the actual memory plugin first",
        path.display()
    );
    path
}
pub fn block<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("native fixture runtime")
        .block_on(future)
}
/// A host whose instances serve with no connection table: the memory door declares no need.
pub fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding()).conns(ConnTable::NoNeeds)
}
/// The actual memory door: linked, or dropped (this package's cdylib, stating what the linked
/// door states).
pub fn image(dropped: bool) -> Image<StoreV4> {
    if dropped {
        Image::cdylib(LIB, busbar_store_memory::door)
    } else {
        Image::linked(busbar_store_memory::door)
    }
}
pub async fn open(dropped: bool) -> impl PersistenceBackend {
    host()
        .store(image(dropped), "memory-product", b"{}")
        .await
        .expect("actual primitive memory opens")
}
