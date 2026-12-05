<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-store-memory

First-party signed kind:store plugin cdylib: the in-memory store, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `store` | `memory` | `busbar-store-memory-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-store-memory` is a `kind: store` busbar plugin on the MIN-3 SDK.

Everything it holds is in RAM and lost on restart (it declares `FB_EPHEMERAL`, and `info` answers
`DUR_EPHEMERAL`). The plugin runs the neutral primitives and reports facts: coherent reads, ordered
generation-checked scan pages, the atomic commit (STORE-TRANSACTIONS M1: slot record, fences, time guard,
predicates, mutations) and an authoritative clock. Values are opaque and wiped when dropped. Core owns
credentials, accounting, claims, collection relationships, retention, fencing and retries; this backend
does not interpret their schemas and decodes no control record.

Each open creates fresh nonzero dataset, atomic-domain and clock identities, so a fresh process starts empty
and there is nothing older to convert or refuse. Slot rows live beside the records, never in them, and a
`DeleteRange` on the slot namespace is the per-writer delete.

## Config

Configured under `memory` or its canonical name `busbar-store-memory`.

Blank settings, `null` and `{}` use host resource admission. The optional positive `input_budget_bytes`
setting is the most request bytes one `read`, `scan` or `commit` accepts. It may not be below the store's
`max_out` (16777216, 16 MiB): core sizes one commit up to that bound, so `open` and `check` refuse a smaller budget
as config, naming both numbers, and the settings schema states that minimum. No secret references are required.

The store converts its own settings in `open` on every load path (boot, reload, admin install): a bag
written by 1.5.5 was never read, so every key in it except `input_budget_bytes` is dropped with one log line
naming the key, never its value; a budget in that bag below `max_out` is dropped too, with its line,
so an upgraded config always opens; and the canonical bag goes back to core through `Open::settled`. Opening the
canonical bag changes nothing (`src/migrate.rs`).

## Versioning

This plugin is versioned independently of busbar: **v1.6.0** here, and it requires **busbar
1.6.0+**, the release whose store interface it implements. Nothing is persisted, so there is no
database to upgrade.

## Build

CI builds the release cdylib in its own step with `--features dropped-in` on the
`busbar-store-memory-plugin` package. `dropped-in` puts the `busbar_plugin` symbol (`export!`) in the
cdylib; a build that links the logic crate as a row carries no export symbol.

## Tests

The workspace tests need no server and no environment variable, so nothing is skipped locally or in CI: a
failing test fails the build in both. `testing/conformance/cases.toml` is the data busbar-release's `busbar-plugin-conformance`
runner drives the built cdylib with (CI job `conformance-kind`).

## Differences from 1.5.5

The plugin implements the MIN-3 store kind (`plugin!(Store, ..)`): no door function, no Statement
rendering, no typed Store backend. Domain operations run in core over the shared persistence owners.

## License

Apache-2.0. See [LICENSE](LICENSE).
