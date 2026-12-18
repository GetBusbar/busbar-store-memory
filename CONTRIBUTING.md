# Contributing to busbar-store-memory

Thanks for your interest in improving `busbar-store-memory`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `store-memory/` holds the plugin's logic and `store-memory-plugin/` is the thin `cdylib` that packages it as a droppable `kind: store` plugin. busbar itself is a git dependency
pinned to the commit in `.busbar-ref`. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the commit in `.busbar-ref`. It runs formatting,
strict Clippy, dependency checks and workspace tests.
The engine tests exercise the store directly. The wire golden test uses the linked
`busbar_store_memory::PLUGIN` through the SDK test host. Neither requires a built
cdylib. Setting `BUSBAR_PLUGIN_CDYLIB` does not change what the workspace tests load.

The separate `conformance-kind` job runs `busbar-plugin-conformance` against the
drop-in library. Keep product assertions in this repository and include negative
cases that distinguish a refused input or failed operation from success. Configure
any real service backends and existing test-only features in this repository's
registry entry. Test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --workspace --locked
```

For drop-in coverage on Linux, use the `busbar-plugin-conformance` runner from
`busbar-release` built against the same Busbar revision as the plugin. With that
runner on `PATH`, run these commands from the repository root.

```bash
cargo build --release --locked -p busbar-store-memory-plugin --lib --features dropped-in
busbar-plugin-conformance --kind store \
  --image "$PWD/target/release/libbusbar_store_memory_plugin.so" \
  --cases testing/conformance/cases.toml --out target/conformance
```

The runner writes `verdict.json` and `report.txt` to `target/conformance`. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
