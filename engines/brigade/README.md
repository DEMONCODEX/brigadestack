# brigade

The single `brigade` binary for the BrigadeStack Rust workspace (package
`brigade-cli`). This crate is CLI wiring only over the ported Rust library
crates (`brigade-work`, `brigade-verify-engine`, `brigade-memory`,
`brigade-fleet-client`). Unported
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
| `work` | `tasks`, `ready` (without `--campaign`/`--parallel-safe`), `next`, `claim`, `release`, `reassign`, `brief`, `hooks` (`install`, `update`, `status`, `uninstall`), `hook-run` / `brigade-hook` (all 9 managed Claude hook events: `SessionStart`, `PostModelSwitch`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PreCompact`, `Stop`, `SessionEnd`), `verify required`, `verify run` (direct `--command` / `--argv-json`, `--manifest`, reuse, identity/patch, `summary.md`, `digests`/signing, prune/archive), `verify runs`, `verify show`, `verify ci`, `verify push-check`, `verify push-gate` (`run`, `install`, `status`, `uninstall`, `report`, `prune`) | `work verify run` optional flags (`--code-graph-timeout`, `--capture`, `--capture-kind`), `work verify plan`, `work closeout`, other `work` subcommands (`done`, `add`, `edge`, ...), and unported flags |
| `outcome` | `list`, `status` (read-only ledger & hash-chain views) | `doctor` (Python also verifies receipts and status projection) and all other `outcome` subcommands (`score`, `capture`, ...) |
| `memory` | `search` (local BM25 + search-log when `[hub] mode = "off"`, without `--include-archived`/`--repair-citations`), `recall` | Hub-mode search (`[hub]` mode `read`/`sync`), all other `memory` subcommands, and unported flags |
| `handoff` | `list`, `show`, `draft` (without `--guard`/`--causal-parent`) | `lint` (Python runs the untrusted prompt-injection scan on every lint; not ported yet), all other `handoff` subcommands, and unported flags |
| `node` | `node` (`--target`, `--machine`, `--json`) | — |
| `fleet` | Read-only `status`, `claims` (list only), `sessions`, `nodes list` | `fleet claims --acquire/--heartbeat/--release` (and their write-mode flags), other `fleet nodes` subcommands, and all other `fleet` subcommands |
| All other verbs | — | `init`, `doctor`, `status`, `operator`, `receipts`, `ingest`, `code`, `evidence`, `hub`, `guard`, `security`, `completions` |

## Known differences from Python in this slice

Python remains the working CLI; these gaps are why entry points are not
switched yet. Unported verbs, subcommands, and flags exit 3 rather than falling
back silently.

- `memory search` with `[hub]` mode `read` or `sync` exits 3 instead of running
  the hub/replica search; it never writes the query to the local plaintext
  search log on that path. Local search accepts `--limit 0` and a missing
  target directory like Python.
- `work verify runs` / `show` read receipts with `serde_json`: they skip receipts
  deeper than serde_json's nesting limit or containing non-standard
  `NaN`/`Infinity` numbers that Python's `json.loads` accepts, and an unreadable
  run subdirectory is skipped rather than failing the metadata check.
- `handoff lint` and `outcome doctor` exit 3: their Python implementations
  include checks not ported to the Rust libraries yet (untrusted
  prompt-injection scanning; receipt verification and status-projection drift).
- `work next --json` emits the library's work-loop subset (`target`,
  `active_session`, `next`, `next_source`, `task_id`, `suggested_command`,
  `ready`); Python's `dogfood`, `next_task`, and `next_issue` sections are not
  ported. `work brief` likewise omits sections from other subsystems listed in
  `engines/work/README.md`, and text renderings omit some Python detail lines.
- `fleet` text tables show raw timestamps for some columns, and the cached
  run-preference fallback and local event-spool warning are not ported. JSON
  payloads are preferred for programmatic use.
- `work verify run` ports direct-command execution (`--command`, `--argv-json`),
  tracked workspace manifest resolution and execution (`--manifest ID|PATH`
  against the trusted Git base/default branch), preflight command/policy
  validation, `brigade-verify-engine::work_run` execution and gating, reuse on
  matching stable trees (`--no-reuse` to force re-execution), bounded
  `changes.patch` capture with `changes_patch_sha256` and tree-change detection,
  `summary.md`, canonical `digests` (sorted relative log SHA-256 hashes,
  canonical `receipt_sha256`, optional HMAC `signature`/`key_id` and confined
  Unix `workspace_signature`/`workspace_key_id`), failure taxonomy, and
  best-effort config-driven retention/archival (`verify_runs_keep`,
  `verify_archive_enabled`, `verify_archive_dir`, integrity checks, append-only
  `index.jsonl`, symlink and overlap safety). Optional run features
  (`--code-graph-timeout`, `--capture`, `--capture-kind`) exit 3 (`NotPorted`).
  Remaining receipt/lifecycle differences from Python:
  - Manifest `verification_contract` declarations are checked only for object
    shape and consequential presence; full contract validation, `budget_use`,
    and `model_completion`/`verification` contract outcome stamping are not
    ported yet.
  - Built-in template manifests (`src/brigade/templates/verify/manifests`) are
    not searched; tracked workspace manifests are resolved.
  - Manifest `subject_binding` resolves `content_fingerprint` from explicit
    manifest fingerprints or `subject_path` file SHA-256 (Python's skill-bundle
    / linked-card `outcome_cmd.artifact_fingerprint` and hook-session start-git
    ownership projection for `subject_clean_at_start` are not ported yet, so
    Rust `patch_backed` receipts keep `subject_clean_at_start: false` and
    `generated_patch_quarantine` is omitted). `subject_path` values must be
    relative, non-traversing paths confined to the target.
  - Retention pruning does not yet port Python's `retained_pending_runs`
    exemption for pending owned-verification runs or recovery-checkpoint /
    cassette export stripping. Runs containing private recovery-checkpoint or
    cassette bodies are not archived or pruned; they stay local until export
    stripping is ported. Corrupt or invalid workspace config aborts pruning
    fail-closed like Python.
  - Receipts still omit Python-side auxiliary sections that are not yet ported
    (`agent_identity`, `brigade_install`, `causal_receipt`, `code_graph_delta`,
    `evidence`, `producer_work_session_id`), and cancellation-signal deferral
    and fleet completion events remain unported.
  - Blank raw `--command` entries are refused up front (exit 2) instead of
    writing a rejected receipt with an empty `planned_commands` entry that
    `work verify push-check` treats as malformed.
- `work verify ci` ports `verify_ci.py` (clean/dirty worktree check ignoring
  `.brigade/work`, GitHub `origin` remote parsing, bounded/scrubbed `gh api`
  check-run lookup with trusted `github-actions` filtering for `ci-gate`,
  `brigade.verify_ci.v1` record persistence under `.brigade/work/verify-ci/`,
  exit-code mapping `0`/`1`/`2`, text/JSON output, and module-level
  `closeout_evidence`/`closeout_summary` helpers).
- `work verify push-check` reads `verify_archive_dir` from `.brigade/config.json`
  when present (falling back to `.brigade/work/verify-archive`) without running
  Python's full config-schema validation, and rejects non-UTF-8 pre-push stdin
  with exit 2 rather than surrogate-escaping raw bytes.
- `work verify push-gate` ports `run [--hook-v2]` (including the direct
  `main_from_env` fast path bypassing clap parsing), `install` (`--mode`,
  `--block-only`, `--dry-run`, `--confirm-insert`, minimal hook creation,
  atomic block replacement with `.bak` backup and race check), `status`,
  `uninstall`, `report` (`--since`, text/JSON aggregation), and `prune`
  (60-second grace period + verify archival). Known differences from Python:
  - Telemetry log rows (`brigade.push_gate.v1`) stamp
    `brigade_install_source: "rust_cli"`, `brigade_source_commit: null`, and
    `brigade_version` from the crate version (`0.1.0`) rather than Python
    wheel/editable provenance/version (`0.37.0`).
  - The `timeout -k` probe checks `timeout` on `PATH` directly (Python
    additionally probes Git for Windows's bundled `bin/bash.exe` `/usr/bin`).
- `work hooks` (`install`, `update`, `status`, `uninstall`) and the `brigade-hook`
  binary / `work hook-run` entry boundary live under `engines/brigade/src/hooks/`
  (dedicated `engines/hooks` crate extraction is deferred until a human
  proof-policy re-pin permits a workspace / `Cargo.lock` change).
  - `brigade-hook` and `brigade work hook-run` implement Python `entry.py`'s
    lightweight flag contract (`--event`, `--package`, `--target/-t`, argparse
    exit-2 errors, and fast-path dispatch without building the full clap tree),
    then route all 9 managed Claude work-loop events through
    `hooks::runtime::hook_run` (no valid managed event returns `NotPorted`
    exit 3):
    - `SessionStart`: bounded 1 MiB stdin parsing, wired target discovery
      (`--target` pin + payload `cwd` + Claude-wired `.brigade/config.json`),
      unwired real-git-checkout init hint (skipping operator home and `.git`
      files such as worktrees/submodules), `brigade_work` brief injection,
      audience-aware `brigade_memory` recall, atomic no-follow session state
      under `.brigade/work/claude-hooks/sessions/` with idempotent `briefed`
      tracking, compaction marker clearing and compaction restore
      (`source == "compact"`), and bounded `hookSpecificOutput` envelope +
      private `hook.log` fail-open diagnostics.
    - `UserPromptSubmit`: wired target check, one-shot pending compaction
      marker claim and work-brief restore (`[Brigade] Context was compacted;
      the workflow rules below are restored.`), and audience-aware prompt
      recall via `brigade_memory`, emitting `hookSpecificOutput` when context
      applies and `{}` otherwise.
    - `PreToolUse`: records monotonic `pending_write_at` (and `pending_bash_*`
      for Bash) under the held session-state lock for direct write tools
      (`Edit`, `Write`, `NotebookEdit`) and confident Bash write commands
      targeting the wired workspace (redirections `>`/`>>`, `tee`, `cp`, `mv`,
      `rm`, `touch`, `mkdir`, `install`, `patch`, `apply_patch`, and common
      mutating `git` subcommands). Non-write tools return `{}`; integrity
      refusals deny with `permissionDecision: "deny"`.
    - `PostToolUse`: sets `write_observed: true` and monotonic
      `last_write_at` / `last_verification_write_at` /
      `last_attributed_write_at`, and clears `pending_write_at` /
      `pending_bash_*` for direct write tools and confident Bash writes
      (including pending Bash entries recorded on `PreToolUse`).
    - `PostToolUseFailure`: conservatively clears pending Bash/write state;
      if a failed Bash command was a confident or pending write, records
      `write_observed: true` so Stop still gates on partial mutations.
    - `PreCompact`: writes a versioned `pending.json` marker under user cache
      (`brigade/claude-hooks/compaction/<stable_hash(session_id, workspace)>/`,
      mode `0600` inside `0700` dirs, rejecting symlinks, operator home, and
      unwired targets) and returns `{}`.
    - `PostModelSwitch`: records switched `model` / `model_source` in local
      session state when `work.mode != "off"` and returns `{}`.
    - `Stop`: honors `stop_hook_active`, respects `work.mode` (`strict` gates,
      `observe`/`off` do not block), treats `write_observed` or active
      `pending_write_at` as requiring verification, evaluates covering verify
      receipts via `brigade_verify_engine::work_gate::evaluate_stop`, emits
      `{"decision":"block","reason":...}` at most once when verification is
      unconfirmed, leaves session state intact on covering receipts and
      `observe`/`off`, and records `ended_unverified` on an already-blocked
      unverified Stop retry (active `stop_hook_active` stops return silently).
    - `SessionEnd`: validates session-state directory integrity without
      creating state or making network calls, and returns `{}`.
    - Package mismatch (`--package != brigade-claude-work-loop@1.5.0`) exits 0
      silently (no stdout) like Python.
    - Known runtime residuals not ported in this slice:
      - Full `memory_content_scan` / `brigade-guard` egress scanner is not
        linked into `brigade-cli` under the lockfile rule, so `connector`
        audience (or any environment/marker refusing `local`) fails closed and
        withholds recall text rather than risking private-class egress. Local
        audience recall also does not run that content scan in this slice.
      - Stop replacement guidance omits Python's `--capture auto` flag until
        Rust `work verify run --capture` is ported; the generated guidance uses
        only flags the Rust CLI accepts today.
      - Session-state integrity refusals fail closed (`decision: block` for Stop
        unless `stop_hook_active`, `permissionDecision: "deny"` for
        `PreToolUse`, otherwise `continue: false`), and Stop no longer deletes
        session state files.
      - Advanced write-attribution and hook features remain unported: full
        recursive shell/heredoc/subshell/script write analysis, git-status
        workspace-tree diff fallback and multi-session foreign-write waiver,
        `PostToolUse` `Skill`/`Read` and dependency-warning checks, manifest
        loop stop checks, hub recall / fleet inbox / presence / local
        heartbeat files, timeout latch worker process, and handoff close-note
        edge cases.
      - Cross-workspace `session_repos` linking is not ported; tool events
        prefer the session `cwd` workspace over `tool_input` paths when `cwd`
        is wired.
  - `work hooks install|update|status|uninstall` port project and user layouts,
    home/user-settings collision refusal, user-scope target pin validation,
    foreign/legacy/duplicate settings reconciliation, sidecar and user-script
    generation (`brigade-claude-work-loop@1.5.0`), `--recall-audience local|connector`
    host-bound markers, and Codex observe-hook cleanup on uninstall.
    On Windows the Rust port keeps local recall explicitly unsupported until the
    Windows `MachineGuid`/file-index binding is ported; connector opt-out writes
    and removes its marker atomically.
  - `hooks::doctor` provides library helpers (`latch_doctor_check`,
    `recall_audience_doctor_check`, `hooks_installation_doctor_check`) ready for
    a future `brigade doctor` port; top-level `brigade doctor` remains
    `NotPorted` (exit 3). `hooks_installation_doctor_check` reports hook-only
    state (`hooks-current`) because instruction-import, skill-freshness, and
    dormancy checks are not ported yet.
- `work verify plan` and `work closeout` remain `NotPorted` (exit 3) because
  they depend on Python graph/session plumbing.
- `node` does not read or print `center_url`/`center_url_status`; the fleet
  client ignores `center_url` on load by design until its validation is ported.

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
| `src/bin/brigade-hook.rs` | Direct hook entry binary (`brigade-hook`). Calls `brigade_cli::hooks::entry::main_from_env`. |
| `src/cli.rs` | The clap command tree, one variant per verb. |
| `src/lib.rs` | Dispatch, `CommandOutcome`, `NotPorted`, version helpers, fast-path dispatch. |
| `src/commands/` | Subcommand argument definitions and dispatch (`work`, `work_hooks`, `work_verify`, `work_verify_ci`, `work_verify_push_gate*`, `outcome`, `memory`, `handoff`, `node`, `fleet`). |
| `src/hooks/` | Claude hook package identity, paths, install/status/uninstall, recall audience, doctor foundations, and `brigade-hook` / `work hook-run` entry/runtime boundary. |
| `tests/` | Binary integration tests (`cli.rs`, `work_outcome.rs`, `work_hooks.rs`, `work_hooks_runtime.rs`, `work_verify.rs`, `work_verify_ci.rs`, `work_verify_push_gate.rs`, `memory_handoff.rs`, `node_fleet.rs`). |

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
