# brigade-hub

A Rust HTTP front for the Python Fleet Hub. Operators run it through
`brigade fleet serve --engine rust` (S10), which delegates database schema
readiness to `brigade-hub` (Rust creates canonical v51 for fresh files,
migrates supported pre-v51 legacy files to canonical v51 using the reviewed
`migrate-v51.json` contract, validates or applies same-version additive repairs
to current v51 files, and lazily creates optional families from the reviewed
`lazy-v51.json` catalog on first native use or through the post-authorization
internal schema handshake on proxied routes), checks the binary
against its recorded checksum and supervises it. Install it with
`brigade setup --component brigade-hub` (Linux only). Cutover and rollback:
[docs/runbooks/fleet-hub-rust-engine.md](../../docs/runbooks/fleet-hub-rust-engine.md).
`brigade-hub --version` prints the version and starts nothing. Install the matching Python package
in the selected interpreter, or set `BRIGADE_HUB_PYTHON` to its interpreter.
Python children run with `-I` from `/`, so `PYTHONPATH` and the working directory
do not supply imports. For source installs, use an editable install with
`python3 -m pip install -e .` from the repository root. The managed upstream
runs the installed `brigade` module with `-m`. Interpreter settings with a path
separator resolve against the original working directory. Bare names such as
`python3` retain PATH lookup.

Relative `BRIGADE_FLEET_DECK_CONFIG` and `BRIGADE_FLEET_FINDINGS_KEY_FILE`
paths resolve against the original working directory before Python starts.
`--deck-config` takes precedence over its environment setting. Findings key
paths expand `~`, and a whitespace-only findings key setting uses the default.
If the original working directory is gone, relative startup paths fail with an
error. When every active startup path is absolute, the hub can fall back to `/`.

The benchmark harness requires an editable install from this checkout and
rejects interpreters that load another Brigade copy.

```sh
brigade-hub --host localhost --token-file ./admin-token --db ./hub.db
```

Managed mode launches Python on a numeric loopback ephemeral port. It creates
a random per-start key, passes it only to the child, and requires it on every
upstream request before routing. The managed switch must equal that key.
Every upstream SQLite connection disables automatic WAL checkpoints and reads
back the setting. Managed Rust sets `BRIGADE_HUB_CHECKPOINT_OWNER=rust` on its Python child,
which suppresses Python's checkpoint thread. Rust maintenance is the sole
checkpoint owner in this mode. Without Rust maintenance, a keyed upstream
keeps its Python checkpoint thread. Standalone Python keeps automatic
checkpoints. External `--upstream` mode starts no Rust maintenance, so its
operator must retain the upstream's checkpoint owner. Managed Rust also sets
`BRIGADE_HUB_SCHEMA_OWNER=rust` alongside the per-start loopback key. The
Python startup helper verifies current v51, WAL journal mode, complete additive
repairs, and valid claim fences read-only before skipping `hub.init_db`; any
failed check refuses to start instead of silently falling back to `hub.init_db`.
When an
authorized proxied handler reaches a lazy `ensure_schema` in managed mode, the
Python child returns the internal `X-Brigade-Schema-Required` signal instead of
running DDL; the front ensures that reviewed family in the audited shared
writer transaction, refreshes the maintenance schema gate without closing
concurrent admission, and retries the buffered request with the internal
`X-Brigade-Schema-Ensured` header (client-supplied internal headers are
stripped). The Python child trusts the ensured header only with the verified
managed handshake, checks the family objects are present, and skips its local
`ensure_schema` DDL for that request; requests refused or rejected before the
handler's lazy schema call, unclassified paths, direct callers, and standalone
Python keep their existing behavior.

Rust resolves the database path through the matching Python runtime before
starting either storage or the managed child, using `Path.home()` for the
default and `expanduser()` for an explicit path. Both processes receive the
same absolute path, including when `HOME` is unset.

Rust replaces incoming internal key and client-address headers with its key
and the TCP peer address. Every Python request address consumer uses that
validated address, including browser trust checks and request logging.
Persisted per-request address auditing is deferred to a later schema slice.

Because `registration`, `heartbeat`, `claims` and `messages` default to
native, a default startup has a native family: when its managed child dies,
the front restarts it after 1
second and then doubling to 30 seconds, back to 1 second after a run of 60
seconds, with a fresh ephemeral port and the same per-start key. Only when
`registration`, `heartbeat`, `claims` and `messages` are all explicitly
proxied (`--route-mode <family>=proxy` for each) does the front exit nonzero
instead, and a service manager restarts the pair. Native routes
keep serving meanwhile. Proxied routes answer 502 `upstream-down`, `/ready`
answers 503, and webhook delivery, which runs in the Python child, pauses.
`/metrics` reports `brigade_hub_upstream_up`,
`brigade_hub_webhook_delivery_paused` and
`brigade_hub_upstream_restarts_total`. `/health` retains the v1
liveness bytes and server header. `GET /ready` reads a background health probe that runs every
second on its own connection with a one-second deadline and returns only `{"ready":true}` or `{"ready":false}`,
with status 200 or 503.
Shutdown stops accepting, closes idle keep-alive connections, answers every
native long poll with its current page, lets in-flight requests finish for at
most 25 seconds, then stops the child, which gets 10 seconds for its own
shutdown. A container stop grace period must exceed 35 seconds.

On a host terminal, the managed Python upstream runs in its own process group
so a group signal reaches `brigade-hub` once instead of both processes. With
`stty tostop` enabled, the upstream stops on its first stderr write because
the terminal treats a write from a background process group as `SIGTTOU`.
Run `brigade-hub` from a service manager, or redirect the upstream's stderr
(for example `brigade-hub ... 2>>hub.log`), when starting it from a terminal.
This is the smaller safe change: piping and draining stderr in the Rust
supervisor would add a second stream to manage and could stall startup if the
reader stops, while a redirect keeps the existing stderr text without a code
change.

`--upstream http://<numeric-loopback>:<port>` uses an existing Python hub.
Its operator must configure matching token, database, deck, sealing and trust
settings. Validation checks the front's supplied settings, not the upstream's
identity, and may initialize or migrate the supplied database. Supply `--db`
explicitly. External mode retains Python's per-source cap. Its lifecycle is
not managed here.

Connect failures return 502 `upstream-down`. Only bodyless GETs receive one
retry, only after a connect failure. Other transport failures return 502
`upstream-outcome-unknown`, since Python may have committed. Header timeouts
return 504. Connect timeout is 1 second, response header timeout 30 seconds,
response idle-body timeout 30 seconds and total response timeout 120 seconds.
The header timeout starts after the request body is buffered. For message lists the header deadline is the body
`wait_ms`, capped at 20 seconds, plus 5 seconds. The original bytes pass unchanged.
After response headers have reached a client, a body failure terminates the
stream. HTTP cannot replace that status with a 504. Clients must treat an
incomplete response as a transport failure.

Limits: 4,096 connections (`--max-connections` overrides), with 256 per TCP
source except a loopback peer of a loopback bind. D29 treats that peer as the
HTTPS front. Global connection limits still apply. A non-loopback bind keeps
the per-source cap even for loopback peers.

Before reading a body, Rust validates bearer digests against active node and
message-principal rows on a dedicated query-only credential pool, never on the
handler pool. The credential pool is sized like the handler pool, with
`hub_threads()` readers (2 to 8) and the same 1,024-job queue, so a flood of
bearer values meets the capacity main had when both shared one pool. Every
native route repeats that check on the same credential pool before it reads:
`claims`, `heartbeat`, `messages`, `registration`, and the memory route's
`Store::authenticate`. Admin digest comparison uses constant-time equality.
Revocation takes effect on the next lookup. A credential read's two seconds
count from when it was queued, as a handler read's do; a memory read counts its
two seconds from when a reader starts, so a search that queued for most of its
limit still gets a full run window. Lookup failure returns 503
`credential-lookup` with `Retry-After: 1`. The request log labels a credential
`node`, `principal` or `admin` only when a lookup named it; `anonymous` when no
token was presented or the lookup found no live row, so an unknown or revoked
token reads as `anonymous`; and `unchecked` when a token was presented but no
lookup completed, including `/health` and `/ready`, which never wait on a
reader for a label.

Each request log line also includes `method` and `route`, even for early
refusals. The method is `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`,
`OPTIONS` or `other`. The route is a fixed endpoint label such as
`/policy` or `/work/items/:id`. Unknown paths use `other`. Route labels
omit query strings and path parameters.

Requests have separate credential, browser and anonymous budgets. Validated
credentials admit 64 requests each and hold at most four of the 16 credential
proxy slots. Browser requests share four proxy slots and anonymous requests
share four. Unvalidated credentials share the anonymous budget of eight
requests, or the browser budget of four on browser routes. Trusted browser
logins hold at most two browser requests. Enrollment is anonymous.

Bodies have an 8 MiB limit and a 30-second read deadline. The 64 MiB request
budget is split into 61 MiB for credentials, 2 MiB anonymous and 1 MiB browser.
One credential reserves at most 16 MiB. Reservation waits at most one second.
A request without a validated credential declaring more than 256 KiB forwards
headers without body bytes, then closes the connection after Python answers.
Python's route-specific status and body survive. Body bytes are released when
upstream response headers arrive. Proxy slots remain held through the response.

JSON responses up to 8 MiB buffer before downstream headers. A separate
64 MiB response budget waits at most one second, then falls back to streaming.
`GET /metrics` reports `proxy_buffer_fallback_total`. Browser and oversized JSON
responses stream with backpressure. A buffered failure returns 502 or 504.
A streamed failure closes the connection and preserves `Content-Length`.

Python remains the route and authorization authority. Authorization and Cookie
pass unchanged, duplicate Set-Cookie headers survive, and hop-by-hop headers
are removed. Identity and scheme headers are stripped unless explicitly trusted
on browser routes. Incoming internal client-address headers are always dropped.
Request and response bytes pass unchanged, without JSON re-encoding.

Releases publish `brigade-hub-linux-amd64` and `brigade-hub-linux-arm64`
after `tests/prepublish.py` passes on each target. The binary supervises its
Python child with Linux process controls (`PR_SET_PDEATHSIG`), so macOS and
Windows builds wait on a port of that supervision.

Verification: execute `engines/hub/verify` through `brigade work verify run`.
The frozen contract drive launches the managed front with:

```sh
registry/skills/verify-brigade/control-brigade.py hub-contract --hub-cmd \
  'engines/hub/target/release/brigade-hub --host {host} --port {port} --db {db} --token-file {token_file}'
```

### Route modes and observations (S9)

Repeat `--route-mode family=native|shadow|proxy` to override a family. The last
value wins. `health`, `metrics`, `registration`, `heartbeat`, `claims` and
`messages` default to native. `health` accepts `native`, `proxy` and
`shadow` on `GET /health`. `/ready` always stays local. `metrics` accepts
`native` only. `registration`, `heartbeat`, `claims` and `messages` accept
`native` or `proxy`: naming one `proxy` is the rollback override that hands
that family back to the Python upstream. `memory`, `policy` and `work` accept
`native` or `proxy` but stay opt-in, with their own rules below. `cold` and
`browser` accept `proxy` only and default to it. `health` is the only family
that has a shadow read audit, so `shadow` is refused for the rest. Selecting an
unavailable native or shadow handler refuses startup. Long-poll requests
cannot be shadowed.

`GET /metrics` requires the admin bearer token. Node, principal, cookie and
query credentials do not grant access. It serves metrics text version 0.0.4.
Writer queue depth, batch size, apply time, commit time, lock wait and aborted
batches read the writer's atomics when the process starts a writer and passes
`Writer::stats()` to `Telemetry::attach_writer`. They are gauges for the last batch
the writer finished, except aborted batches, a counter. Lock wait runs from taking a
command off the queue to holding the hub write lock, the arbiter turn included, and
is recorded when the wait fails too. With `registration`, `heartbeat`,
`claims`, `messages`, `policy` and `work` all proxied, the front starts no
writer at startup, because the Python upstream commits every write, so these
six stay `NaN` with a help line that says so. A native `registration`,
`heartbeat`, `claims`, `messages`, `policy` or `work` family starts that
writer, and the six read it. In managed mode, the first authorized proxied
handler that requests a lazy family through the internal schema-required
handshake starts the shared writer then (once) to ensure that family; a pure
proxy with no lazy traffic stays writer-free. Reader
queue depth sums the jobs waiting in the handler and memory reader pools, as it
did before the credential pool split; it does not include credential lookups.
The reader counters, `brigade_hub_reader_jobs_total`,
`brigade_hub_reader_queue_wait_seconds_total`,
`brigade_hub_reader_run_seconds_total` and
`brigade_hub_reader_timeouts_total{reason=...}`, carry a `pool` label of
`handler`, `lookup` or `memory`. A timeout names its cause: `aged-in-queue`,
`run-deadline`, `caller-gone`, or `queue-full` for a full queue that turned the
job away before a reader saw it. A pool this process did not open reads `NaN`.
CPU queue depth reads the CPU pool. Both are 0 when idle,
and `NaN` only where no pool is attached. Each is a single unlabeled sample with no
`# TYPE` line, as S9 published it. Checkpoint metrics use S4b's samples when this
front owns maintenance, including busy results, failures, WAL frames,
checkpointed frames, WAL bytes and outstanding frames (`checkpoint_stall_frames`).
The external-upstream mode has no local checkpoint sampler and reports an
unavailable stall value. Long-poll, memory and webhook metrics arrive with their
own handlers. S9 itself changed no writer or bench code.

Shadow comparisons use the shared `hub-shadow-rules.json` drive policy. Stored
values are exact. A dedicated read-only, query-only watch connection samples
`data_version` before forwarding and after comparison. A stable mismatch is
definite. With intervening commits, at most two more reads distinguish a
transient match from an inconclusive mismatch. Boundary and projection helpers
require handler evidence for budget exhaustion or purge eligibility. Health
has neither exception. Mismatch JSON logs contain status codes, result, first
JSON pointer and SHA-256 body digests, with no bodies.

Request JSON logs count streamed bytes through completion or disconnect and
include a generated request ID, family, status, elapsed seconds and credential
kind. Labels and logs omit request queries, identities and bearer material.

### Native policy routes (Slice 5, opt-in)

The opt-in `policy` family serves the policy reads and the admin policy writes
natively: `--route-mode policy=native` handles `GET /policy`,
`GET /policy/status`, `GET /policy/inventory` and `POST /policy` actions
`preview`, `save` and `rollback`. The default stays `proxy`; naming
`policy=proxy` is the rollback override. Every other `POST /policy` action
(`resolve`, `prepare`, `acknowledge`, routing, reservations, observations,
delegations, `refresh`, `quota-ingest`, `inventory-ingest`) is authenticated
and checked natively, then handed back to the Python upstream before any
write. `/work` and `/work/*` use the opt-in `work` family below; every
`/deck/*`/dashboard/browser route stays on the Python upstream in the `browser`
family. There is no shadow mode for `policy` yet.

Previews and writes preserve Python bytes: ordered JSON objects with
`json.dumps` spacing and ASCII escapes, stored documents and canonical digests,
Python `int()` query parsing (`limit`, `history`), the policy-shaped 401 for a
missing bearer versus the generic `_caller` 401 for an unknown or revoked
token, admin-only document writes, node-token `node_id` spoof refusal, and the
`--allow-admin-writes` refusal for node actions posted with the admin token.
The missing-bearer 401 uses the policy-shaped error body for both GET and
POST. A `token` query parameter is left to the front's existing refusal.
Reads run on the handler pool in one query-only snapshot; a lookup-pool
timeout returns 503 `credential-lookup` and a reader timeout returns 503
`reader-timeout`.

Admin `preview` writes nothing and reports conflicts, validation errors, pin
violations, the leaf diff and the affected consumers, repositories and
sessions. Admin `save` and `rollback` run as one durable command on the shared
hub writer with the Python schema's compare-and-swap on `expected_version`,
canonical document validation and digesting, pinned-seat refusal, the memory
verifier sidecar check (`fleet-hub-memory-verifiers.json` beside the database),
the 14-day idle-session sweep, and the same `fleet_policy_revisions` and
`fleet_policy_meta` rows Python writes. Rollback appends a new monotonic
revision carrying `rolled_back_from` and `restored_revision`; `revision` or
`to_revision` follows Python's truthy fallback. Invalid save/rollback bodies,
memory policy prechecks (`422 invalid-memory-policy`), stale versions
(`409 revision-conflict`) and verifier refusals match Python's status and
payload bytes.

`GET /policy/inventory` lazily creates the optional
`fleet_model_inventory_observations`, `fleet_model_inventory_projections`,
`fleet_model_inventory_aliases` tables and `idx_fmi_obs_coverage` index on its
first native use through the shared writer, validating the exact reviewed shape
before commit; a read-only reader never creates schema, and without a writer
the route keeps its proxy fallback. Two Python-only edges leave the request to
the upstream instead of guessing: an out-of-range history `limit`
(`list_revisions` currently raises an uncaught `FleetHubError` there) and
`GET /policy/status` while `work_items` has rows (the Worklore burn evaluator
is not ported yet). `GET /policy/status` still reports the empty/unknown queue
shape when `work_items` is empty, including pending autotick rows and route
denials.

### Native Worklore reads and mutations (opt-in)

The opt-in `work` family serves Worklore reads, phase-1/phase-2 lifecycle
mutations, phase-4 verification mutations, phase-5 ownership actions and the
final adapter import batch mutation with `--route-mode work=native`.
The default stays `proxy`; naming `work=proxy` is the rollback override, and
`work=shadow` is refused. The native read routes are
`GET /work/items`, `GET /work/events`, `GET /work/campaigns`,
`GET /work/campaigns/:key`, `GET /work/queue/burn`, `GET /work/queue/ready`,
`GET /work/items/:id`, `GET /work/items/:id/events`,
`GET /work/items/:id/ownership`, `GET /work/items/:id/prepared-handoff`,
`GET /work/items/:id/required-checks` and
`GET /work/items/:id/merge-completion`. Responses preserve Python bytes:
ordered JSON with `json.dumps` spacing and ASCII escapes, campaign
spec/member fingerprints, pagination cursors, the link projection (including
Python's retained `source_acceptance_json` key), burn exclusion buckets,
readiness graph and campaign/ownership authority checks, and caller node
scoping for `burn` and `ready`. `GET /work/items/:id` also returns its
campaign backlink, recent events and paged links.

The native phase-3 read routes cover ownership, prepared handoff, required
checks and merge completion. `GET /work/items/:id/ownership` returns the public
ownership snapshot with Python's derived liveness state, basis and freshness
against the caller's clock, including interactive-session, claim, lease and
linked-run facts; an `X-Worklore-Holder` header applies the same canonical
nonce, holder and expired-lease checks as the holder writes. `GET
/work/items/:id/prepared-handoff` returns the bounded read-only handoff view:
normalized item/ownership/checkpoint fields, the stored report revalidated
through the same `fleet_dot` ownership-report allowlist (including Python
3.12's syntactic IPv4/IPv6 global-unicast evidence-host policy, Unicode
case-insensitive secret/header metadata rules and private-path matching), and
deduplicated execution-linked run references with truncation. `GET
/work/items/:id/required-checks` and `GET /work/items/:id/merge-completion`
project the required-checks-observed event against the item/ownership/link/
predecessor state digest, with Python's PR-link matching, inherited graph
walker, 300-second freshness window, token and evidence-binding digests, and
waiting-reason rules. HTTPS evidence ports follow Python `urlsplit` spellings:
leading-zero and empty ports are accepted, while non-digit, >65535 and
overflowing digits are refused. All four read routes run write-free on the
handler pool and keep unknown item tails proxied. Python's prepared-handoff
checkpoint field order was also made deterministic so its JSON bytes no longer
depend on hash-randomized set iteration.

The native phase-1 mutation routes are `POST /work/items`,
`PATCH /work/items/:id`, `POST /work/items/:id/transitions`, `POST /work/edges`
(single edge and `{"edges": [...]}` batch), `DELETE /work/edges/:id`, and
`POST /work/campaigns`. They run as replayable commands on the same shared hub
writer as the other native families, so schema, transaction, timeout and audit
behavior match those routes. Responses and stored rows match Python for the
ported contract: `If-Match` CAS and required-header rules, `Idempotency-Key`
item creation (same actor and key returns the stored item, changed payload is
`import-conflict`), `created`/`updated`/`transitioned` events with the next
global event sequence, acceptance and claimability checks (open blockers,
parent/child rules and dependency cycles), atomically validated edge batches,
campaign creation/re-creation with spec fingerprint, immutable offer,
closed-campaign, member override-conflict and ownership-summary rules, and
Python's number-lexeme semantics (integer literals such as `-0` and values
beyond 64 bits stay integers; Python accepts JSON values outside serde_json's
number or string model on the upstream via `Proxy`). The 256 KiB Worklore
body bound, DELETE empty-body rule, Content-Length/Transfer-Encoding framing,
Python JSON structural bounds, ownership `_text` checks and validation order,
and Python error payloads apply before any write. A SQLite failure during a
native write returns the shared writer's `503 {"error": "hub busy", ...}`
envelope rather than Python's `500 internal-error`; the stored rows still roll
back atomically.

The native phase-2 mutation routes cover the remaining core item lifecycle:
`POST /work/items/:id/attempts`, `POST /work/items/:id/completions`,
`POST /work/items/:id/links`, `DELETE /work/items/:id/links/:link_id` and
`POST /work/items/:id/execution`. They run on the same shared writer and match
Python for the ported contract: attempt started/failed/reset actions with the
100-event ceiling, run-id validation, idempotent run/action retries, fleet-run
ownership for node tokens, reset operator rules and claimability on `started`;
multi-step completions with the shortest legal path, evidence-token bounds,
`If-Match` CAS and the campaign `done` precondition; operator link add/delete
including global identity uniqueness, the 200-link ceiling, adapter-owned link
protection, source-policy/became-native details and link projection bytes;
execution links including own-run enforcement, hub-run lookup, cross-item and
historical campaign relink conflicts, fleet-run retention trimming, campaign
holder/generation capability checks and nonce-echo rejection. Campaign holder
capability, `X-Worklore-Generation` and `X-Worklore-Holder` follow Python's
`require_campaign_write` and nonce rules. Known residual: a non-string JSON
array/object `link_type` makes Python's set-membership check raise `TypeError`
(proxy `502 upstream-outcome-unknown`) while the native route answers
`403 link-forbidden`; this is a Python-side crash and stays a follow-up rather
than changing Python semantics here.

The native phase-4 verification mutation routes are
`POST /work/items/:id/required-checks`,
`POST /work/items/:id/required-checks/compare` and
`POST /work/items/:id/merge-completion`. Observation accept validates and
normalizes the trusted report like Python (64-hex binding/evidence digests,
strict UTC `Z` timestamps, bounded subject/proof allowlists, credential/private
path checks, duplicate provenance and waiting-reason rules), requires
`Idempotency-Key` and replays the deterministic `checks-<digest>` event with
`idempotency-conflict` on changed payloads, enforces the 200-observation
capacity and subject-to-link binding, checks enrollment and the shared operator
gate, and runs on the shared hub writer with the same event rows, detail JSON
order and view bytes. Compare runs read-only on the handler reader pool,
preserving Python's validation order (including reporting invalid timestamps
after subject validation), fresh lock-fenced snapshot/evidence binding,
`green`/`waiting` bytes and operator/query gating. Merge completion validates
the bounded merge envelope, requires a reference-shaped `Idempotency-Key`,
replays the deterministic `merge-<digest>` event, checks the current
required-check subject, freshness, parents/merge-tree/overlap and terminal
predecessors, then walks `completion_path` and records the transition,
`completion-recorded` and `github-merge-observed` events in one writer
transaction, returning the completed item. All three routes validate the empty
query after the base caller guard and before the operator gate, and malformed
or unported bodies are never partially applied.

The feature gate matches `worklore_http.enabled()` and runs before auth:
`BRIGADE_WORKLORE_ENABLED` when recognized (`1`/`true`/`yes`/`on` or
`0`/`false`/`no`/`off`), otherwise `[fleet.worklore] enabled = true` in
`$BRIGADE_HOME/fleet.toml` (default `~/.brigade/fleet.toml`). A disabled hub
answers `404 {"error": "not found"}` for every `/work` request. A missing or
unknown bearer gets the generic `401 {"error": "unauthorized"}`, a revoked
node `401 {"error": "unauthorized: node token revoked"}`, and a node token
whose id is the reserved `admin` actor `403 forbidden`. Operator-gated
mutations (item create/patch/transition, edges, campaigns, completions and
links) require the admin token or a node named by
`BRIGADE_WORKLORE_OPERATOR_NODES` or `[fleet.worklore] operator_nodes` in
`fleet.toml` (the env override wins even when empty, entries are trimmed,
deduplicated, and capped at 32, invalid ids and `admin`/`unknown` are
ignored); a plain node gets `403 forbidden` `operator token required`.
`POST /work/items/:id/attempts` and `POST /work/items/:id/execution` are
node-addressable like Python: they still reject revoked, bogus, missing
bearers and the reserved `admin` node id, and each mutation applies its own
store-level rules (reset requires admin/operator, attempt `started`/`failed`
for a node token requires an owned fleet-run link, execution requires the node
to name its own run, and campaign members require the current holder
capability). Operator configuration is resolved once per request, and the
writer command rechecks the bearer under its transaction.
Query parsing, allowed-key validation, bounded limits and cursors, and error
payloads match Python, including Python 3.12 `datetime.fromisoformat`
timestamp acceptance for burn/campaign eligibility, credential-shaped value
detection, and Unicode-decimal limit/cursor parsing. The parity harness
(`engines/hub/tests/worklore_native.py`) runs in `hub-python`.

Reads run on the handler pool in one query-only snapshot; bearer digests use
the lookup pool. A lookup timeout returns 503 `credential-lookup` and a reader
timeout returns 503 `reader-timeout`. Native reads never write or create
schema. `work_edges` is treated as absent when the optional table is missing,
matching Python's lazy Worklore edge schema, and a native edge write creates it
from the reviewed `lazy-v51.json` catalog on first insert, validating the exact
table and index shape in the shared writer transaction and rolling back on
failure.

The native phase-5 ownership action route is `POST /work/items/:id/ownership`
for all nine Python actions (`offer`, `withdraw`, `accept`, `take`,
`checkpoint`, `report`, `handoff`, `release`, `recover`). It validates the
256 KiB body bound, query rejection (`unknown ownership query field`),
`If-Match` CAS, required idempotency key and canonical nonce header with
Python's order and private-data rules; canonicalizes each action body
(including the bounded ownership report envelope and the private-data,
single-line and absolute-path checks); authorizes admin/operator, enrolled
holder, generation, offer target, holder hash and fresh-acceptance nonce
rules in the shared hub writer transaction; and records deterministic
`own-<digest>` events with Python's idempotency replay, immutable history,
campaign take authority, per-node concurrency/lease and report history
rules. Checkpoint path admission scans the latest ownership restrictions in
the same transaction, matching Python's repository/path-conflict bound,
8-conflict/7 KiB output ceiling, truncated flag, credential-reflection
refusal and `path-scope-*` payloads. All ownership writes use the shared hub
writer, arbiter and audit rows, and their snapshots and event detail JSON
order match Python for the ported cases. Checkpoint path validation checks
every path before duplicate rejection, and corrupt stored ownership replay or
report-history JSON maps to Python's 400 `field-bound` payload.

The final native Worklore mutation route is `POST /work/imports`. It runs on
the shared hub writer and keeps Python's 5 MiB import body bound (other
Worklore mutations stay at 256 KiB) and plain-node non-operator behavior:
admin and operator calls parse and validate the body, while a plain node gets
`403 forbidden` `operator token required` without parsing the import body;
reserved node ids and revoked, bogus or missing bearers keep their earlier
refusals. Validation matches Python's adapter/source namespace, observation
field order and private-data bounds, JSON structural bounds,
dependency/evidence shapes and Content-Length/Transfer-Encoding framing.
Imports enforce adapter cursor ownership, per-identity revision refusals with
`refused_details` capped at 20, canonical link/acceptance projections,
idempotency receipts with legacy raw-hash fallback, import-key and adapter-event
retention, storage ceilings and deterministic event detail JSON order, while
valid and refused siblings apply atomically in one writer transaction.

Unknown mutation tails and methods stay on the Python upstream and return
`Proxy` before body parsing or any write, as do unknown `/work` and item
subpaths. A `token` query parameter is refused by the front's existing rule
before routing. A disabled gate answers 404 as in Python. With the managed
upstream down, a native `work` family keeps serving the ported routes while
proxied routes answer 502 and the front restarts the upstream like the other
native families.

S5 registration handlers run natively by default; `--route-mode registration=proxy`
rolls the family back to the Python upstream. This serves `GET /nodes`, `POST /nodes` and `POST /message-principals`
natively. Registration flips last in cutover phase 3. Rust owns schema readiness for fresh, supported pre-v51 historical, and current-v51 databases, same-version v51 additive repairs, and the reviewed lazy-family catalog (`lazy-v51.json`), both at managed startup and offline via `brigade-hub ensure-schema --db <PATH>` (used by `fleet_hub_backup` staging and `scripts/benchmark_fleet_paging.py` when a verified Linux binary is present, with Python `init_db` retained only as the cross-platform/no-binary fallback); the managed Python upstream verifies the handoff read-only and refuses to start if Rust did not produce a valid current v51 WAL database. Native Worklore edge writes and native policy inventory reads create their optional families themselves; on proxied routes Python keeps authorization and validation and raises its internal schema-required signal only when an authorized handler reaches lazy `ensure_schema`, after which the managed front creates the family through the shared writer, refreshes maintenance readiness, and retries with the keyed `X-Brigade-Schema-Ensured` mark so Python skips local DDL. Refused, malformed, or unclassified requests, direct callers, and standalone `--engine python` keep normal Python behavior, as listed in the Rust engine runbook.

S7 claims handlers run natively by default (`--route-mode claims=proxy` rolls back).
This serves `GET /claims` and every `POST /claims` action natively, with
generation fencing, retired holders, lease expiry and `claim.expired` events
through the same writer as registration. Three cases stay on the Python
upstream. `GET /owners` joins policy, sessions and Grok Bot state. A
`GET /claims` while Grok Bot leases are active needs Python's display
projection. A `POST /claims` whose target is not ASCII needs Python's
`repr()` of the target in its refusal text.

S8 messages handlers run natively by default (`--route-mode messages=proxy`
rolls back). This serves the `POST /messages` actions `send`, `reply`, `ack`,
`list`, `sent`, `sent_lookup`, `count`, `identity`, `keys_get`,
`manifests_get` and the three `question_*` actions through the same writer as
registration and claims, with sealed envelope checks, sender and fleet storage
quotas, `message.created` events and the `BRIGADE_FLEET_MESSAGES_*` storage
policy plus `--require-sealed`. Writes run Python's retention housekeeping in
the same transaction, its 32-row sealed purge included, but delete at most
1,024 expired messages per command where Python deletes all of them at once.
Reads already hide expired rows, so a backlog, for example after a shorter
retention window, drains over later commands with the same visible results
and never holds a command past the writer deadline. Reads never write:
they hide expired rows, show a `reply_to` to an expired parent as null, and
show every sealed row acknowledged at least 7 days ago as its tombstone, so a
native read never returns ciphertext past its lifetime, even with a purge
backlog. A stored sealed row too corrupt to make a tombstone reads as
`content_expired` with no envelope once its lifetime ends. The maintenance
thread runs the same retention as a writer command at most once a minute,
with a 256-row sealed purge and at most 1,024 expired messages deleted per
command, and pauses under the read-only audit.

A `list` with `wait_ms` waits natively: the recipient's wake epoch is marked
before every read, native commits move it after they commit, and woken
waiters re-read in groups of up to 256 per reader job. While anyone waits,
or a poll that may wait is still in its first read, a watch thread on its own
read-only connection samples `PRAGMA data_version` every 250 ms and wakes the
recipients of messages another process committed. Native commits also move
that connection's `data_version`, so they get a second, harmless notify. A
waiting `list` holds no request body and no body-byte reservation. Waiter
caps: 2 per principal, 64 per source except the front, and 3,072 in total at
the default 4,096 connections, which keeps 1,024 for requests that do not
wait. Only waiters count: idle keep-alive connections never refuse a wait.
A principal revoked, or given a new token, while it waits gets the
`message_sender_inactive` error on its next re-read and no rows. The token
check is stricter than the Python hub's `list`, which checks only that the
principal is active.

These stay on the Python upstream:

- `who` and `claims`, which build paging snapshots over sessions and claims.
- `keys_publish`, whose stored record keeps the client's key order, which
  serde_json does not.
- Every `events_*` action.
- Sealed sends while a hub identity is installed, which need Python's checks
  of the signed identity metadata.
- An `enqueued_at` outside the common
  `YYYY-MM-DDTHH:MM:SS[.fff|.ffffff][Z|+HH:MM]` forms.
- Bodies serde_json reads differently from `json.loads` (an integer `-0`, or
  `NaN`, `Infinity`, `1e400` and lone surrogate escapes). For `list`, `sent`
  and `sent_lookup` this has two costs. A `list` with `wait_ms` waits on
  Python's own long poll, which hears only Python's commits, so a native send
  to that recipient reaches the poll at its deadline instead of at once. And
  Python answers with its 32-row sealed purge, so with a purge backlog above
  32 rows those reads can return ciphertext past its 7-day lifetime.

Under the read-only audit the native families read `HUB_AUDIT_CLOCK` when `--test-clock-file` is absent,
and the audit traces every write statement a native connection runs.

Hub memory (S13a) runs with `--route-mode memory=native`. This serves
`POST /memory` from `fleet-hub-memory.db` beside the hub database, which the
Rust hub creates on first start and owns (Python never opens it). Without a
`memory` route mode, `/memory` is an unknown path and the Python upstream
answers `404 {"error": "not found"}`, which clients read as "this hub has no
memory". `memory=proxy`, or a memory file that cannot be opened or migrated,
answers `503 {"error": "hub busy", "reason": "memory-unavailable"}` while the
rest of the hub keeps serving. Every memory write commits while the memory
writer holds the hub file's write lock, after re-reading the caller's
credential (D23). The content scan hook reports unavailable until S18, so no
write raises a card's trust, and `import` answers `503 memory_scan_unavailable`.
After restoring the memory file from a copy, start a new `log_epoch` before
serving it with `brigade-hub memory-restore-epoch --memory-db <file>`, with
the hub stopped ([memory operations](../../docs/memory-operations.md#restoring-the-memory-database-from-a-copy)). `/metrics` adds `brigade_hub_memory_*` lines for batches,
hub-lock residence and wait, authority timeouts and the residence bucket.

`search` (S13b) answers from an in-memory lexical index that the hub builds
from the memory file at start and the memory writer updates after every
commit. It scores with BM25 (k1=1.2, b=0.75), using the local scorer's
tokenizer and card fields, over the live cards in the scopes the caller can
read, and breaks ties by `cards/<card_id>.md`, then scope. A write answers
with its `seq`. A `search` with `min_seq` waits up to 500 ms for the index to
reach it and otherwise answers with `retrieval.stale: true`. If the index
cannot follow a commit, searches keep the last good snapshot, marked stale,
until a background rebuild from the store replaces it. A failed rebuild
retries on its own, starting at 100 ms and doubling to 30 s, so a card
retired during an index failure leaves search without waiting for another
write, and a new index failure during that backoff starts the next try at
once. Each commit adds one delta segment. Whenever the newest 8 deltas share
a merge level, they merge into one delta a level up, from their postings
alone, so small commits never rebuild the main segment. Past 64 deltas,
every delta merges into one. A rebuild starts once delta documents pass 10%
of the main segment or once a quarter of the indexed documents are dead
(each needs at least 256 documents). When the hub stops, it stops and joins
the rebuild thread before the memory writer closes, so no thread keeps the
memory file open after it. `/metrics` adds the committed and indexed `seq`, the lag
between them, the stale flag, segments, documents, publications, failures,
rebuilds and the last build's time.

The query is refused with `memory_query_invalid` when it is over 4,096 UTF-8
bytes as sent (a guard on normalization's work, with its own message) or
over 256 characters after normalization. A query with no word characters is
matched literally, as the local scorer does, and every match scores 0.0. The
hub reads the visible cards in answer order (`cards/<card_id>.md`, then
scope), up to 1,000 cards or 4 MiB of card text. When more cards are visible
than that budget, it also stops at `limit` matches. Its `matches` are the same
as a full scan's first `limit`. When every visible card fits the budget,
`match_count` is exact, as in the local scorer. A scan that stops before the
last visible card answers `retrieval.truncated: true`, and then `match_count`
counts only the matches it read, so it is a lower bound.

The Unicode tables in `src/memory/pytables.rs` and the goldens in
`tests/lexical-golden.json` come from Python 3.12, the version the Hub
workflow pins, and R0 parity holds against Python 3.12. Brigade runs on
Python 3.11 and later, and a local search on another minor version can
tokenize characters that version's Unicode data classifies differently. After
a change to the local scorer or a new pinned Python minor version, regenerate
both with `PYTHONPATH=src python engines/hub/tests/lexical_golden.py --write`
from the repository root. `tests/memory.py` checks that they are current and
runs gate R0 (same ids, order and scores as `bm25`) on
`evals/memory-retrieval`.

`tests/anchor-reservation-golden.json` records the bytes the local proposal
writer produces when it reserves claim-anchor ids, and the hub's anchoring
transform must match it exactly, including trailing blank lines and CRLF.
Regenerate it with
`PYTHONPATH=src python engines/hub/tests/anchor_reservation_golden.py --write`;
`tests/memory.py` checks it is current too.

Front-matter lists go through a copy of the subset of `ast.literal_eval` that
cards use, including base-prefixed integers, lone surrogate escapes (shown as
U+FFFD), trailing `#` comments and CPython's limit of 200 nested brackets.
Where it differs, the hub keeps the raw text: a `\N{name}` escape, because
the hub ships no Unicode name table, and a base-prefixed integer over 4,300
decimal digits, where Python raises `ValueError`. A card with such a line can
score differently from the local search. A surrogate pair written as two
escapes, as `json.dumps` writes 🎉, is two lone surrogates to Python and two
U+FFFD to the hub, so the hub's `tags` show `��` where a local search shows
🎉. Tokens and scores are the same. Joining the pair for display alone would
need a second copy of each tag, because the literal match must still see two
characters as Python does.

Acceptance drives can use `--test-clock-file PATH` to share a deterministic
clock with the managed Python upstream. This flag is for throwaway fixtures.

### Native heartbeat (S6)

Heartbeat runs natively by default; `--route-mode heartbeat=proxy` rolls it
back to the Python upstream. The native handlers serve `POST /events`, `GET /status` and
`POST /sessions`. `GET /sessions` stays on the Python upstream because its body
carries `nodes_unknown`, the T3 observer health view, which has no native
projection. Shadow mode
is refused until a heartbeat shadow audit exists. The native commands share
one hub-file writer with registration, claims and messages. Event and session
admission is non-durable, with the durable queue reserve left for claims and
credentials. Every batch takes queued durable commands first, so a claim waits
for the batch in flight rather than every heartbeat ahead of it. Each class
stays in arrival order. A heartbeat that has waited 5 s, half its budget, at
the head of the ordinary queue (a sweep: 125 ms) runs first in the next batch,
one per batch, and one whose deadline passes is answered `503 writer-timeout`
at the next pick. So sustained claim load delays heartbeats but cannot leave
them unanswered. Every commit still uses `FULL`.

An event object or an array of up to 1,000 events validates before insertion.
Dedupe keys, receipt timestamps, optional fields and `run.failed` outbox rows
follow Python. A refusal rolls its command back. The writer rechecks the schema
version and caller under its write lock. Local sessions retain their start time
while active, end a prior checkout identity on a Claude or Codex move, and keep
T3 provider links when an update omits the link field. Reads project active and
historical sessions, cloud presence, last known seats and stale T3 observations.

Compatibility fallbacks remain on the matching Python upstream: event bodies
with execution context, non-ASCII or control-bearing node identities, negative
integer zero and integers beyond SQLite's range, cloud session writes, session
requests with keys needing Python string representation, JSON spellings that
serde rejects, token query parameters, and status rows with exotic datetime
spellings. Cloud session reads are native. These fallbacks preserve the existing
validators and error bytes and are not a claim that every heartbeat input has
been ported. Port the extended validators before requiring heartbeat to survive
upstream failure for those inputs.

The S6 load procedure and deployment observation are in
[bench/README.md](bench/README.md). `writer_commit_duration_seconds` adds
cumulative histogram buckets for every COMMIT attempt, failed commits included.
Subtract the buckets at the run boundaries to bound commit p99. The existing
last-batch gauges keep their meaning and cannot measure every commit.

### Opt-in shadow verify CAS (`/verify-cas`, RFC 3.5 Phase 3)

Passing `--verify-cas-config PATH` (or setting `BRIGADE_VERIFY_CAS_CONFIG`)
enables an additive, self-contained SQLite store and authenticated `POST
/verify-cas` route for signed per-nodeid verify CAS entries and bundles
(`brigade.hub-verify-cas-config.v1`). Absent this flag, default Hub behavior
and existing Hub schema ownership are unchanged.

- Authentication happens before reading body bytes via `Authorization: Bearer`
  compared in constant time against SHA-256 token digests; query tokens are
  refused.
- Only `VerifierPrincipal` tokens may write entries/bundles (`put_entry`,
  `put_bundle`), purge escape siblings (`purge_escape`), or clear volatile
  flags (`volatile_clear`). `Reader` tokens are read-only (`get`,
  `export_bundle`, `stats`, `volatile_list`, `audit_log`).
- Every write and every read verifies the Ed25519 signature, signer principal,
  key id, active generation, optional policy digest, hermetic proof, and row
  integrity digest; unsigned, tampered, wrong-generation, or volatile entries
  are refused.
- All writes, purges, and volatile state changes append structured rows to
  `hub_cas_audit_log`. No gate or selector cutover is enabled.

