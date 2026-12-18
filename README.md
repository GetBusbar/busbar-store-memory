# busbar-store-memory

The ephemeral in-memory `kind: store` backend for Busbar 1.6.0. It is linked into the default Busbar 1.6.0 distribution. Core-only builds can load it as a signed drop-in plugin instead.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `store` | `memory` (canonical: `busbar-store-memory`) | `busbar-store-memory` (logic, rlib) · `busbar-store-memory-plugin` (drop-in cdylib) | 1.6.0+ | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

`busbar-store-memory` is a `kind: store` plugin built on the MIN-3 plugin SDK (`busbar-plugin-sdk`). It runs the neutral store primitives and reports facts back to core. It does not interpret domain data.

| Property | Behavior |
|---|---|
| Durability | Ephemeral. Everything lives in RAM and is lost on restart. The plugin declares `FB_EPHEMERAL`, and `info` answers `DUR_EPHEMERAL`. |
| Primitives | `read`, `scan`, `commit`, `clock`, `info` |
| Reads | Coherent reads over the current dataset. |
| Scans | Scans return ordered pages. A continuation checks the scanned namespace's generation. For `GENERATION_NS`, the scan generation advances once per commit that changes generation records. `SCAN_FLAG_ALLOW_CHANGE` permits a continuation across a generation change even when the request supplies a generation. |
| Commit | Atomic commit (STORE-TRANSACTIONS M1) covering the slot record, fences, time guard, predicates and mutations. |
| Clock | Authoritative store clock. |
| Values | Opaque to the store. Values are wiped when dropped. |
| Identity | Each open creates fresh nonzero dataset, atomic-domain and clock identities. A fresh process starts empty, so there is never older data to convert or refuse. |
| Slot rows | Slot rows are stored beside records, never inside them. A `DeleteRange` on the slot namespace removes the targeted writer's slot rows and leaves ordinary records intact. |
| Request bound | `max_out` is 16777216 bytes (16 MiB). Core sizes one commit up to this bound. |

Core owns credentials, accounting, claims, collection relationships, retention, fencing and retries. This backend does not interpret their schemas and does not decode any control record.

## Configuration (Busbar 1.6.0)

The default Busbar 1.6.0 binary links this store, so no plugin directory is needed. Configure it under `memory` or its canonical name `busbar-store-memory`:

```yaml
store:
  memory: {}
```

Blank settings, `null` and `{}` all use host resource admission. To cap request size, set `input_budget_bytes`:

```yaml
store:
  memory:
    input_budget_bytes: 33554432   # 32 MiB; must be >= 16777216
```

| Setting | Type | Default | Description |
|---|---|---|---|
| `input_budget_bytes` | positive integer | unset (host resource admission) | The maximum request bytes that one `read`, `scan` or `commit` accepts. It must be at least `max_out` (16777216, 16 MiB). `open` and `check` refuse a smaller value as a config error that names both numbers. |

No secret references are required. The settings schema is [`store-memory/src/settings.schema.json`](store-memory/src/settings.schema.json), and it states the minimum.

### Signed drop-in (core-only builds)

Builds that do not link the store can load it as a signed plugin. Place the **signed plugin tarball** in `plugins.dir` and enable plugin loading:

```yaml
plugins:
  enabled: true
  dir: plugins

store:
  memory: {}
```

The [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) covers signing, verification and loading.

## Upgrading from 1.5.5

The 1.5.5 store never persisted anything, so there is no database to migrate. The store converts its own settings in `open` on every load path: boot, reload and admin install. The rules are in [`store-memory/src/migrate.rs`](store-memory/src/migrate.rs):

- **Unknown keys:** A settings bag written for 1.5.5 was never read. Every key in it except `input_budget_bytes` is dropped, with one log line per key that names the key only.
- **Below-floor budget** — The store treats settings as legacy only if it removes at least one unknown key. In that case it also drops a positive `input_budget_bytes` below `max_out` and logs both numbers. If `input_budget_bytes` is the only key, it must be at least 16777216 bytes (16 MiB). Otherwise `open` and `check` refuse the configuration.
- **Malformed budget:** A malformed `input_budget_bytes` fails parsing before any cleanup, and `open` refuses it as config.
- **Settled bag:** The canonical bag goes back to core through `Open::settled`. Opening an already-canonical bag changes nothing.

<details><summary>Differences from Busbar 1.5.5</summary>

- The plugin implements the MIN-3 store kind (`plugin!(Store, ..)`). It has no door function, no Statement rendering and no typed Store backend.
- Domain operations run in core over the shared persistence owners. The store only runs the neutral `read`, `scan`, `commit`, `clock` and `info` primitives.

</details>

### Versioning

This plugin is versioned independently of Busbar. It is **v1.6.0** and requires **Busbar 1.6.0+**, the release whose store interface it implements.

## Building & Testing

This workspace has two crates:

- `store-memory` (`busbar-store-memory`): the logic and its plugin header (`PLUGIN`). It is an rlib that exports no symbol.
- `store-memory-plugin` (`busbar-store-memory-plugin`): a thin cdylib that packages the same header. The `dropped-in` feature exports it as `busbar_plugin`. A build that links the logic crate carries no export symbol.

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

### Workspace tests

```sh
cargo test --workspace
```

These tests are self-contained and need no server, no environment variable and no prebuilt cdylib. The wire golden test, [`store-memory-plugin/tests/wire_golden.rs`](store-memory-plugin/tests/wire_golden.rs), calls the linked `busbar_store_memory::PLUGIN` directly through the SDK's host side. It compares the result against [`store-memory-plugin/tests/wire_golden.txt`](store-memory-plugin/tests/wire_golden.txt).

### Drop-in cdylib and conformance

Build the drop-in image as a release library with the export feature enabled:

```sh
cargo build --release -p busbar-store-memory-plugin --features dropped-in
```

Conformance runs as a separate step against that built cdylib, not as part of `cargo test`. The package declares the cdylib as a test artifact under `BUSBAR_PLUGIN_CDYLIB`. [`testing/conformance/cases.toml`](testing/conformance/cases.toml) and [`testing/conformance/suites.tsv`](testing/conformance/suites.tsv) hold the case data that Busbar's plugin conformance runner drives the image with.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

Apache-2.0. See [LICENSE](LICENSE).
