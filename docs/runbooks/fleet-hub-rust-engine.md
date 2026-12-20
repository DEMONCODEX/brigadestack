# Rust hub cutover and rollback

This runbook moves an existing Fleet Hub from the Python engine to the Rust
hub, `brigade-hub`, and back (S10 in
[the v2 hub design](../phase-v2-hub-architecture.md#cutover)). It is written
for the production hub on the LXC hub host
([Fleet hub on a Proxmox LXC](fleet-hub-proxmox.md)). The dogfood Compose
recipe runs the Rust engine once its pinned Brigade has it
([Dogfood hub from the Compose recipe](fleet-hub-dogfood.md)).

Both engines serve the same `fleet-hub.db`. The Python hub runs on as the
Rust hub's managed loopback upstream for proxied routes, so a rollback is a
restart with `--engine python`, on the same file.

Rust owns schema readiness for fresh v51 creation, pre-v51 historical
migrations, current-v51 validation, same-version additive repairs, and the
reviewed lazy-family catalog: `brigade-hub` creates the canonical v51 schema
and default rows (in WAL mode, with `user_version=51`), migrates supported
pre-v51 databases to canonical v51 in one audited write transaction with
data-preserving transformations matching Python's `fleet_hub.init_db`,
validates an existing v51 file, or repairs missing additive columns, indexes,
triggers, tables, and backfills in one audited write transaction. A newer or
negative `user_version` is refused before anything binds. When Rust has
ensured the schema, the managed Python upstream verifies the handoff read-only
(current `user_version=51`, WAL journal mode, valid claim fences, and no
missing additive repairs) and skips its own `init_db` call; if verification
fails under `BRIGADE_HUB_SCHEMA_OWNER=rust`, managed Python refuses to start
instead of silently falling back to `init_db`. Rust also validates the exact
optional/lazy table and trigger shapes in `required.json`, creates
`work_edges` on the first native Worklore edge write and the model inventory
family on the first native `GET /policy/inventory`. For lazily owned proxied
families in managed mode, Python keeps route authorization and request
validation: when an authorized handler reaches a lazy `ensure_schema` without
a prior ensured mark, it raises an internal signal and the HTTP layer returns
the internal `X-Brigade-Schema-Required` header instead of running DDL. The
front ensures that family through the audited shared writer, refreshes the
maintenance schema gate, and retries the buffered request with
`X-Brigade-Schema-Ensured`. The Python managed handshake verifies the
Rust-ensured objects read-only and skips local DDL for that marked retry.
Standalone `--engine python`, direct callers, and non-managed upstreams keep
Python's `init_db` and on-demand `ensure_schema` DDL.

`--engine auto` is the default: it runs the Rust hub on Linux when a verified
`brigade-hub` is installed (or `BRIGADE_HUB_BINARY` names one with its
checksum), and otherwise serves with the Python hub, logging which it chose.
`--engine python` forces the Python hub (the rollback/opt-out), and
`--engine rust` always requires the Rust one, failing closed when it is
missing or unverified.

## What `--engine auto` does

`auto` is the default. It runs the Rust engine only when all of these hold: this is
Linux; a `brigade-hub` resolves from the installed state or
`BRIGADE_HUB_BINARY`; its SHA-256 matches the recorded checksum; and the file
passes the ownership and mode checks. Otherwise it runs the Python hub and
prints one `brigade fleet hub engine: auto chose python: <reason>` line. A
broken install therefore keeps serving on Python. Name `--engine rust` when a
broken Rust hub must stop startup instead.

## What `--engine rust` does

`brigade fleet serve --engine rust` keeps every flag `fleet serve` has. It:

1. classifies the database schema before anything binds and delegates fresh,
   current-v51, and pre-v51 legacy databases to `brigade-hub`: Rust creates,
   migrates, validates, or applies same-version v51 additive repairs itself,
   and lazily creates optional families from the reviewed catalog on first use
   (native routes directly, and proxied routes through the post-authorization
   internal schema-required handshake and buffered retry). A file with a newer
   or negative `user_version` is refused. The managed Python upstream then
   verifies the schema read-only (v51, WAL, valid claim fences, no missing
   additive repairs) and skips `init_db`, refusing to start if verification
   fails; standalone `--engine python` and legacy/direct `init_db` callers keep
   using Python's schema owner.
2. checks the `brigade-hub` binary's SHA-256 against the checksum recorded
   when it was installed, and refuses to start on a mismatch.
3. runs `brigade-hub`, which binds the port and starts
   `brigade fleet serve` (Python) as its child on an ephemeral loopback port,
   keyed by a value generated at each start.
4. forwards SIGTERM and SIGINT, logs `brigade fleet hub listening on` once
   `/health` answers and `brigade fleet hub stopped cleanly` after a clean
   stop.
5. watches `/health` every 10 s and exits 1 after 3 failures in a row, so the
   service manager restarts the unit.

If `brigade-hub` exits for any reason, `fleet serve` exits with its status.

Shutdown: `brigade-hub` stops accepting, answers native long polls with their
current page, drains for at most 25 s, then sends the Python hub SIGTERM and
waits up to 10 s. Give the unit or container a stop timeout above 35 s.

Upstream crashes: with at least one family native, `brigade-hub` restarts a
Python hub that died after 1 s, doubling to 30 s, and back to 1 s after a run
of 60 s. Native routes keep serving. Proxied routes answer
`502 {"error": "upstream unavailable", "reason": "upstream-down"}`, `/ready`
answers 503, and webhook delivery pauses with its outbox rows kept. With
the default modes at least one family is native, so a dead managed upstream
is restarted by default. Only with `registration`, `heartbeat`, `claims`
and `messages` all named `proxy` does `brigade-hub` exit instead, as
before S10, and the service manager restarts both.

## Schema ownership and remaining Python DDL

Rust owns fresh v51 creation, pre-v51 historical migrations, current-v51
validation, and the same-version v51 additive repair path mirrored from
Python's `fleet_hub._apply_schema`, `fleet_hub._missing_additive_columns`,
`fleet_hub_events.ensure_schema`, and `fleet_hub_claims.validate_schema`. The
historical migration DDL and constants come from
`engines/hub/schema/migrate-v51.json`, generated from Python's schema modules
by `engines/hub/schema/lockstep.py --capture-migrate`; the repair DDL comes
from `engines/hub/schema/repair-v51.json` (`--capture-repair`); and
`required.json` records every accepted fresh, migrated, and repaired table
layout. Rust runs fresh creation, pre-v51 migrations, and repairs under
`BEGIN IMMEDIATE` (after switching WAL and tightening file permissions), with
`HUB_AUDIT_FILE` tracing every write and `HUB_AUDIT_DB_ROUTE` redirecting the
whole bootstrap connection, and rolls back atomically on any failure or
post-migration validation error.

Rust also owns the reviewed lazy-family catalog in
`engines/hub/schema/lazy-v51.json`, generated from Python's `ensure_schema`
functions by `engines/hub/schema/lockstep.py --capture-lazy` (`--generate`
refreshes it with the other contracts). Lockstep verifies that every optional
table and trigger in `required.json` is covered by exactly one family, that
each family's DDL recreates the exact reviewed structure, that repeated ensures
are idempotent, and that the additive `memory_used` upgrade for
`fleet_t3_observations` matches the legacy and current variants. On native
paths, Rust ensures:

- `work_edges` on the first `POST /work/edges` (single or batch), through the
  shared hub writer transaction;
- `fleet_model_inventory_observations`, `fleet_model_inventory_projections`,
  `fleet_model_inventory_aliases`, and `idx_fmi_obs_coverage` on the first
  native `GET /policy/inventory` when `policy=native` has a writer. The reader
  pool itself stays query-only; without a writer that route keeps its proxy
  fallback.

The managed front reuses the same audited shared-writer command when an
authorized proxied handler raises the internal schema-required signal. Rust
does not duplicate Python's route table, credential roles, or body validation:
Python's route dispatch and authorization run first, and only the handler's
lazy `ensure_schema` call asks the front to create the reviewed family. This
covers every lazy family in the catalog on whichever proxied route or action
reaches it — MCP reports/deck, skills reports/review pages, project boards,
node projects/snapshots, T3 observations, model inventory, Worklore edges under
`work=proxy` including Python's non-empty path-segment slash variants, and
policy migration when called. Authenticated route, role, JSON/schema, and
binding-mismatch refusals that run before a handler's lazy `ensure_schema` are
returned by Python without any Rust DDL; admin dashboard form paths verify
their CSRF authorization before lazy `ensure_schema` (semantic form-field
errors may be reported after first-use table creation). Every Rust-ensured path
rechecks that the database is still the supported
schema version before DDL, validates the family against `required.json`
(including an already-present family) before commit, runs inside the audited
writer transaction (or a standalone bootstrap transaction with WAL and secure
storage), rolls back on failure, and refreshes the maintenance schema cookie
and readiness gate without closing admission for concurrent requests. Fresh v51
still leaves these families absent until first use, and `required.json` accepts
only absence or the exact reviewed structure.

Managed Rust sets `BRIGADE_HUB_SCHEMA_OWNER=rust` on its Python child only
together with the per-start managed loopback key. The Python startup helper
checks that handoff read-only: current `user_version=51`, WAL journal mode,
complete additive repairs, and valid claim fences. Only then does it skip
`hub.init_db` and open the existing database without DDL. If any check fails
(unmigrated pre-v51, non-WAL journal mode, missing additive columns or indexes,
claim-fence refusal, or a missing/other schema), managed Python refuses to
start with `FleetHubError` instead of silently falling back to `hub.init_db`.
Startup retention skips the write transaction when there is no expired or
duplicate data to remove; expired rows still trigger the same transaction and
purge batches as before. `--engine python` never sets the handoff and keeps
Python as the rollback schema owner. Databases created or migrated by Rust
(including optional families) remain valid under rollback: Python's `init_db`
and `ensure_schema` see their exact reviewed structures and leave them in
place.

When an authorized Python handler reaches a lazy `ensure_schema` in managed
Rust mode without an ensured mark, the child raises `RustSchemaRequired` and
the HTTP layer returns status 421 with the internal
`X-Brigade-Schema-Required` header naming one reviewed family (never running
Python DDL). The front accepts only an exact catalog family, ensures it through
the audited shared writer, refreshes maintenance readiness, and retries the
buffered request with the internal `X-Brigade-Schema-Ensured` header
(client-supplied internal headers are stripped before forwarding). The Python
managed handshake trusts that mark only with the matching per-start key,
verifies the family's tables/indexes/triggers (and the
`fleet_t3_observations.memory_used` column) are present read-only, and skips
the local `ensure_schema` DDL; a marked family with missing objects raises
instead of silently skipping. Requests Python refuses or rejects before its
lazy `ensure_schema` call, unclassified paths, direct callers, and standalone
`--engine python` keep their normal behavior without Rust DDL.
`fleet_policy_migration` (and its twelve `fleet_policy_guard_*` triggers) is in
the reviewed catalog and the Python handshake, but its activation has no HTTP
route in this revision, so direct library callers remain the only first-use
path and keep Python DDL.

Offline schema preparation: `brigade-hub ensure-schema --db <PATH>` runs the
same Rust `schema::ownership::ensure` path (fresh v51 creation, pre-v51
migration, additive repair, and current-v51 validation) without binding a
socket or starting a Python upstream. `fleet_hub_backup` restore staging
invokes a verified `brigade-hub ensure-schema` binary for pre-v51 or unrepaired
backup copies when available on Linux (failing closed on real Rust schema
refusals) and `scripts/benchmark_fleet_paging.py` uses the same helper.

Still Python-owned (intentional):

- Standalone `--engine python` rollback/opt-out (`fleet_hub.init_db` and
  on-demand `ensure_schema`), plus non-managed upstreams.
- Cross-platform / no-binary fallback in `src/brigade/fleet_hub_backup.py` and
  `scripts/benchmark_fleet_paging.py` when `brigade-hub` is unavailable
  (non-Linux, not installed, or older binary without `ensure-schema`). Current
  v51 backup copies open directly via `fleet_hub.open_db` and skip both.
- Historical fixture capture and lockstep contract tooling
  (`engines/hub/schema/lockstep.py`, `engines/hub/schema/capture_upgrades.py`).
- Direct Python library callers, unit/parity tests, and `fleet_policy_migration`
  activation (no HTTP route in this revision).

## Settings

| Setting | Where | Meaning |
|---|---|---|
| `--engine auto|rust|python` | `ExecStart` | `auto` is the default: it runs `brigade-hub` when a verified one is installed, else Python. `rust` requires it and fails closed. `python` forces Python (the rollback/opt-out). |
| `--route-mode FAMILY=MODE` | `ExecStart`, repeatable | `brigade-hub` route modes. `health`, `metrics`, `registration`, `heartbeat`, `claims` and `messages` default to `native`; naming one of the last four `proxy` rolls that family back to the Python upstream. `health` accepts `native`, `proxy` or `shadow`. `metrics` accepts `native` only. `memory` accepts `native` or `proxy` but stays opt-in: without a `memory` route mode `/memory` answers 404 from the Python upstream, and `memory=proxy` answers 503 `memory-unavailable`. `policy` also stays opt-in: `policy=native` serves the three policy reads and the `POST /policy` admin `preview`, `save` and `rollback` actions natively, leaves the remaining policy actions on the Python upstream, and `policy=proxy` rolls the family back. `work` stays opt-in too: `work=native` serves the Worklore GET reads (`/work/items`, `/work/events`, `/work/campaigns`, `/work/campaigns/:key`, `/work/queue/burn`, `/work/queue/ready`, `/work/items/:id`, `/work/items/:id/events`, `/work/items/:id/ownership`, `/work/items/:id/prepared-handoff`, `/work/items/:id/required-checks` and `/work/items/:id/merge-completion`), phase-1 writes (`POST /work/items`, `PATCH /work/items/:id`, `POST /work/items/:id/transitions`, `POST /work/edges`, `DELETE /work/edges/:id` and `POST /work/campaigns`), phase-2 lifecycle writes (`POST /work/items/:id/attempts`, `POST /work/items/:id/completions`, `POST /work/items/:id/links`, `DELETE /work/items/:id/links/:link_id` and `POST /work/items/:id/execution`), phase-4 verification writes (`POST /work/items/:id/required-checks`, `POST /work/items/:id/required-checks/compare` and `POST /work/items/:id/merge-completion`), phase-5 ownership actions (`POST /work/items/:id/ownership`: offer, withdraw, accept, take, checkpoint, report, handoff, release and recover) and adapter batch imports (`POST /work/imports`) natively (compare on the read-only reader pool, writes through the shared hub writer; feature gate, auth, operator/holder capability, path admission, campaign/report, 5 MiB import-bound and body rules match Python); unknown Worklore paths, methods and tails stay on the Python upstream, and `work=proxy` rolls the family back. `cold` and `browser` default to `proxy` and accept `proxy` only. `shadow` is refused for every family but `health`. |
| `--memory-config PATH` | `ExecStart` | The `hub.toml` that `brigade-hub` reads `[memory]` from, instead of the one beside the database. A file named here that cannot be read or does not validate stops startup. The hub log names the file it read. |
| `--hub-binary PATH` with `--hub-sha256 HEX` or `--hub-sha256-file PATH` | `ExecStart` | Run this binary instead of the one `brigade setup --component brigade-hub` installed. The checksum file may be `sha256sum` output. |
| `BRIGADE_HUB_BINARY` | unit `Environment=` | A `brigade-hub` to use instead of the installed one, verified with `--hub-sha256`, `--hub-sha256-file`, or the `<binary>.sha256` beside it. |
| `--port 0` | `ExecStart` | Any free port. The watchdog and the listening line use the address `brigade-hub` reports binding. |
| `XDG_DATA_HOME` | unit `Environment=` and the setup command | Where `brigade setup` records the installed binary. Use the same value for both. |
| `BRIGADE_HUB_PYTHON` | unit `Environment=` | The managed Python hub's interpreter. Defaults to the interpreter running `fleet serve`, so both engines come from one install. |
| `BRIGADE_HUB_WATCHDOG_INTERVAL`, `BRIGADE_HUB_WATCHDOG_FAILURES`, `BRIGADE_HUB_WATCHDOG_STARTUP` | unit `Environment=` | Seconds between `/health` checks (10), failures before a restart (3), and seconds allowed for the first answer (120). |
| `BRIGADE_HUB_WATCHDOG_NETNS=1` | container only | Also exit after 3 checks that find only loopback in the network namespace. |

`brigade-hub` ships for `linux-amd64` and `linux-arm64` only. The binary
must be a regular file, not a symlink, owned by root or the service user,
and writable by its owner alone. `fleet serve` opens it once, checks that
descriptor's SHA-256, and runs the same descriptor, so replacing the file
after the check has no effect on what runs.

## Install the binary

On a host that runs a tagged release, install it from the release manifest.
The production unit runs as root with `ProtectHome=true`, so keep the record
and the binary outside `/root`:

```bash
install -d -o root -g root -m 0755 /opt/brigade-components
XDG_DATA_HOME=/opt/brigade-components XDG_CACHE_HOME=/var/cache/brigade \
  brigade setup --component brigade-hub
```

A later plain `brigade setup`, or `brigade update`, with the same
`XDG_DATA_HOME` keeps `brigade-hub` installed and upgrades it with the rest.
`fleet serve --engine rust` refuses a `brigade-hub` recorded for another
Brigade version, so upgrade both together.

Before a release ships the binary, build it from the same commit as the
installed Brigade and name it explicitly:

```bash
# On a build host, at <BRIGADE_GIT_REF>:
cd engines/hub && cargo build --locked --release --bin brigade-hub
sha256sum target/release/brigade-hub > brigade-hub.sha256
# On the hub host:
install -d -m 0755 /opt/brigade-hub/<BRIGADE_GIT_REF>
install -m 0755 brigade-hub /opt/brigade-hub/<BRIGADE_GIT_REF>/brigade-hub
install -m 0644 brigade-hub.sha256 /opt/brigade-hub/<BRIGADE_GIT_REF>/brigade-hub.sha256
```

## Cutover, phase by phase

Each phase and its gate are in the design's
[Cutover](../phase-v2-hub-architecture.md#cutover) table. Take an online
backup (`brigade fleet backup`) before each step.

Phase 1, the front: every family proxied. The proven families now default
to native, so reproducing the all-proxy phase 1 front takes the explicit
rollback flags on the `ExecStart` below:
`--route-mode registration=proxy --route-mode heartbeat=proxy --route-mode claims=proxy --route-mode messages=proxy`.
Without them the front starts in the phase 3 end state. Add the engine and the stop
timeout to the unit with a drop-in:

```bash
systemctl edit brigade-fleet.service
```

```ini
[Service]
Environment=XDG_DATA_HOME=/opt/brigade-components
TimeoutStopSec=45
ExecStart=
ExecStart=/usr/local/bin/brigade fleet serve --engine rust --host 127.0.0.1 --port 3774 --db /var/lib/brigade/fleet-hub.db --trust-forwarded-proto
```

For a binary built before the release, add
`--hub-binary /opt/brigade-hub/<BRIGADE_GIT_REF>/brigade-hub --hub-sha256-file /opt/brigade-hub/<BRIGADE_GIT_REF>/brigade-hub.sha256`
and leave out `XDG_DATA_HOME`. Then:

```bash
systemctl daemon-reload
systemctl restart brigade-fleet.service
journalctl -u brigade-fleet.service -n 50 --no-pager
curl --fail --silent --show-error http://127.0.0.1:3774/health
curl --fail --silent --show-error http://127.0.0.1:3774/ready
```

The log shows `brigade fleet hub listening on 127.0.0.1:3774 (brigade-hub front, ...)`.
Run the S29 read-only probe from the hub host against the loopback port, as
the gate requires.

Phase 3 is now the default for `registration`, `heartbeat`, `claims` and
`messages`: they start native with no flag at all. The flags from the
phase 3 rollout (`--route-mode heartbeat=native` in S6 step 2a,
`claims=native` in S7 step 2b, then `messages=native` and
`registration=native`) still work and are redundant unless pinning against
an earlier `proxy`. To stage the cutover one family at a time again, pin
the families not yet cut over to `proxy` and remove each pin after its
gate passes. Phase 4 is unchanged: memory stays opt-in with
`--route-mode memory=native`. `policy` also stays opt-in: add
`--route-mode policy=native` to serve the policy reads and admin `preview`,
`save` and `rollback` writes natively; the remaining POST actions stay on
the Python upstream, and `policy=proxy` rolls the family back. `work` also
stays opt-in: add `--route-mode work=native` to serve the Worklore GET reads
(including ownership, prepared handoff, required checks and merge completion),
phase-1 item, transition, edge and campaign writes, phase-2 attempt,
completion, link and execution writes, phase-4 required-check observation,
compare and merge-completion writes, and phase-5 ownership actions (offer,
withdraw, accept, take, checkpoint, report, handoff, release and recover)
natively, including `POST /work/imports` with its 5 MiB bound and
plain-node body-skip behavior; unknown Worklore paths, methods and tails stay
on the Python upstream, and `work=proxy` rolls the family back. Each change is the same
drop-in edit, then `systemctl daemon-reload` and a restart.

## Rollback

One family: add or change its `--route-mode <family>=proxy`, then
`systemctl daemon-reload` and restart. Seconds. Removing the flag does
not roll a default-native family back: it restores the native default.

The whole Rust hub, on the same files:

```bash
systemctl revert brigade-fleet.service   # or set --engine python and remove every --route-mode from the drop-in
systemctl daemon-reload
systemctl restart brigade-fleet.service
curl --fail --silent --show-error http://127.0.0.1:3774/health
```

With `--engine auto` in the unit, removing `--engine rust` is not a rollback
on a host where `brigade-hub` is installed: auto selects it again. Name
`--engine python` to force the Python hub.

The Python hub opens the file the Rust hub left, live `-wal` and `-shm`
files included. During the rollback the Python hub answers 404 on
`/memory`. Clients with a replica watermark keep spooling memory writes and
flush when the Rust hub returns.

Rollback to a pinned backup, for a planned move between hosts or when the
running file must not be reused:

1. Fence: `systemctl stop brigade-fleet.service`. Nothing writes from here.
2. Take the final online backup:
   `brigade fleet backup --db /var/lib/brigade/fleet-hub.db --dest <BACKUP_DIR>`.
3. Start the pinned Python hub (`--engine python`) on that copy, check
   `/health` and the S29 probe on its loopback port, then move the name.

Never start a rollback hub on a scheduled backup: it misses every write
since it was taken. Losing the host is disaster recovery through
`brigade fleet restore`, in the Proxmox runbook.

## What the tests cover

- `engines/hub/tests/upstream_restart.py`: native claims commit while the
  Python hub is killed, proxied routes answer 502, `/ready` answers 503 and
  then 200 after the restart. Its negative case runs with every proven
  family explicitly proxied and confirms that hub exits and the probe
  reports failures. A third case launches with no `--route-mode` at all
  and confirms the proven families are native by default: a native claim
  commits during the crash, native `/status` keeps serving, a proxied
  cold route answers 502, and the upstream restarts.
- `engines/hub/tests/engine_rollback.py`: the drive through the Rust
  engine, then the Python engine on the same files and on a pinned backup,
  with every row still readable. Its negative case deletes one claim row
  from a copy and expects the comparison to report exactly that row.
- `engines/hub/tests/prepublish.py`: the release job's pre-publication
  acceptance on each Linux target.
