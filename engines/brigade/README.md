# brigade

The single `brigade` binary for the BrigadeStack Rust workspace (package
`brigade-cli`). This crate is CLI wiring only over the ported Rust library
crates (`brigade-work`, `brigade-memory`, `brigade-fleet-client`). Unported
verbs, unported subcommands, and unported flags exit with code 3 and
`` `brigade <verb>` is not ported yet `` on stderr. The Python `brigade`
remains the working CLI until parity is proven and entry points switch.

Verbs: `init`, `doctor`, `status`, `version`, `operator`, `receipts`,
`handoff`, `memory`, `ingest`, `work`, `outcome`, `code`, `evidence`, `fleet`,
`hub`, `node`, `guard`, `security`, `completions`.

## Implemented vs NotPorted commands

| Verb | Implemented in Rust | Still NotPorted (exit 3) |
|---|---|---|
| `version` | `version`, `--version`, `-V` | — |
| `work` | `tasks`, `ready` (without `--campaign`/`--parallel-safe`), `next`, `claim`, `release`, `reassign`, `brief` | All other `work` subcommands (e.g. `verify`, `done`, `add`, `edge`, ...) and unported flags |
| `outcome` | `list`, `status`, `doctor` (read-only ledger & hash-chain inspection) | All other `outcome` subcommands (e.g. `score`, `capture`, ...) |
| `memory` | `search` (local BM25 + search-log, without `--include-archived`/`--repair-citations`), `recall` | All other `memory` subcommands and unported flags |
| `handoff` | `lint` (without `--content-guard`), `list`, `show`, `draft` (without `--guard`/`--causal-parent`) | All other `handoff` subcommands and unported flags |
| `node` | `node` (`--target`, `--machine`, `--json`) | — |
| `fleet` | Read-only `status`, `claims` (list only), `sessions`, `nodes list` | `fleet claims --acquire/--heartbeat/--release`, other `fleet nodes` subcommands, and all other `fleet` subcommands |
| All other verbs | — | `init`, `doctor`, `status`, `operator`, `receipts`, `ingest`, `code`, `evidence`, `hub`, `guard`, `security`, `completions` |

## Convention for porting a subsystem

One subsystem per new library crate under `engines/<subsystem>` speaking
existing on-disk formats; a single integrator owns
`engines/brigade/src/main.rs` and CLI wiring.

- A port creates `engines/<subsystem>` and puts its logic, tests and argument
  types there. The root `Cargo.toml` members glob `engines/*` picks the crate
  up, so ports do not edit it. It reads and writes the files the
  Python implementation does, so both CLIs work on one workspace.
- The integrator wires it in: a dependency in this crate's `Cargo.toml`, the
  verb's arguments in `src/cli.rs` in place of `Unported`, and a match arm in
  `run` in `src/lib.rs`. Subsystem ports do not edit this crate.
- No placeholder crates. A crate is added when its subsystem is ported.

## Layout

| File | Contents |
|---|---|
| `src/main.rs` | Entry point. Calls `brigade_cli::main_from_env`. |
| `src/cli.rs` | The clap command tree, one variant per verb. |
| `src/lib.rs` | Dispatch, `CommandOutcome`, `NotPorted`, version helpers. |
| `src/commands/` | Subcommand argument definitions and dispatch (`work`, `outcome`, `memory`, `handoff`, `node`, `fleet`). |
| `tests/` | Binary integration tests (`cli.rs`, `work_outcome.rs`, `memory_handoff.rs`, `node_fleet.rs`). |

## Workspace

The root `Cargo.toml` is one workspace over every crate directly under
`engines/` (members glob `engines/*`): this crate and the four engines
(`brigade-guard`, `code-graph`, `hub`, `verify`), with one root `Cargo.lock`.
A directory under `engines/` without a `Cargo.toml` must be in `exclude`, as
the Go `evidence-ledger` is, or cargo fails to load the workspace.
From the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo build --locked --workspace
cargo test --locked --workspace
./target/debug/brigade --help
```

- Clippy needs `--all-features`: without it `brigade-code-graph` fails
  `-D warnings` on two `unused_mut` in its tests, as it does on its own.
- The hub tests start Python children, so `cargo test --workspace` needs a
  `python3` that imports this checkout's `brigade` package (an editable
  install, or `BRIGADE_HUB_PYTHON`). See `engines/hub/README.md`.
- Per-engine commands still work, with `--manifest-path` or from the engine
  directory, and all resolve against the root `Cargo.lock`. `code-graph`, `hub`
  and `verify` each have a `.cargo/config.toml` that keeps output in
  `engines/<engine>/target` when cargo runs from that directory, where CI and
  packaging expect it. `brigade-guard` has none, because
  `tests/test_guard_native_pin_and_bench.py` forbids an engine-local cargo
  config there, so it builds into the root `target/`. So does any cargo run
  from the repository root, including with `--manifest-path`.
- `engines/brigade-guard/Cargo.lock`, `engines/hub/Cargo.lock` and
  `engines/code-graph/Cargo.lock` remain. Python tests read the first two for
  pin checks, and the code-graph Docker image builds from that directory
  alone. Cargo ignores all three inside this repository.
