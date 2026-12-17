# Hub schema variants

Python owns all pre-v51 migrations, direct `init_db` callers, and the fallback
first-use `ensure_schema` DDL for standalone Python, anonymous or
browser-session-only proxied requests, and unclassified callers. Rust owns
fresh v51 creation, current-v51 validation, same-version v51 additive repairs
mirrored from Python's `_missing_additive_columns`,
`fleet_hub_events.ensure_schema`, and `fleet_hub_claims.validate_schema`, the
reviewed lazy-family DDL catalog in `lazy-v51.json`, and the managed front's
pre-ensure of proxied lazy first-use families for requests carrying a live
bearer credential recognized by its lookup, through the audited shared writer
(marked to the keyed Python child with the internal ensured-family header so
its matching `ensure_schema` verifies the objects read-only and skips local
DDL). `repair-v51.json` is generated from Python's schema
modules by `lockstep.py --capture-repair`, and `lazy-v51.json` is generated
from Python's `ensure_schema` functions by `lockstep.py --capture-lazy`
(`--generate` rewrites all three contracts). Rust accepts a
complete recorded table variant, including column order, normalized DDL,
nullability, defaults, checks, keys, foreign keys, and indexes. It never
combines per-column alternatives. `required.json` contains the accepted
structures. `variant-inventory.json` records every differing field with its
fresh and upgraded values and sources.
DDL normalization is one pass. Quoted text (`'..'`, `".."` and backticks,
with doubled-quote escapes, and `[..]`) and comments (`--` through its newline,
`/* .. */`) are copied unchanged, so a CHECK, default or trigger body that
accepts other values never compares equal. Elsewhere a whitespace run becomes
one space, dropped at either end, after `(`, and before `,` or `)`. SQLite's
ADD COLUMN splices `, col` in front of the closing parenthesis, so a table
created with its `)` on its own line keeps a newline before the first appended
comma. Whitespace means SQLite's ASCII set. `lockstep.py` and
`src/schema/mod.rs` implement the same rule, and both are tested against
`normalize-cases.json`, including pairs that must stay distinct. Nothing else
is normalized. Unknown objects remain refused.

The fixtures cover schema versions 1 through 48 present in repository history,
all published releases containing `fleet_hub.init_db` (v0.27.0 through v0.30.0),
the storage-parity v22/v34 captures, and supported legacy regression builders.
Versions absent from history were never separate capturable revisions.
The fixture header records the exact source commit or release.

A hub upgraded across several releases keeps every release's ADD COLUMN
order, which one replay of an old capture through today's `init_db` cannot
show. `capture_upgrades.py --chains` opens one database with each listed
revision's `init_db` in turn and records the result as a `chain-*.sql`
fixture. `chain-v02-v03-v14-v15-v21.sql` is the path observed on the
production hub. `production-v50.sql` holds that hub's `claims` and
`model_policy` DDL at schema v50 (DDL only, no rows), and both fixtures
produce the same accepted variants.

| Table | Migration and possible difference from fresh |
| --- | --- |
| events | `_EVENTS_ADDITIVE_COLUMNS`, context repair: appended order and DDL. The v4 test builder also permits nullable original event fields. |
| claims | `_migrate_claims_table`: pre-holder tables are recreated, lease columns append in migration order. DDL and order differ. A v2 table upgraded by v3 gets lock columns first, then harness, role, job and session. |
| model_policy | v8 rebuild changes the key to seat, then roster columns append. DDL and order differ. A v8 to v14 table upgraded by v15 (reasoning, brigade_cli, t3_instance_id, t3_service_tier), then v21 (brigade_model), then v32 or later (t3_model) has its own order, recorded from the chain fixture. |
| model_leases | roster linkage columns append. No residual difference in captured layouts. |
| grokbot_jobs | `fleet_hub_grokbot.ensure_schema`: additive job columns change order and DDL. |
| grokbot_operations | additive operation columns. No residual difference in captured layouts. |
| run_preference | v19 research/security/scout append, v48 chef rename. Order and quoted rename DDL differ. |
| interactive_sessions | Cloud context and provider link append. DDL and order differ for independent repairs. Python appends the nullable Rex metadata column during v51 startup repair. Rust accepts both complete layouts from before the Rex repair. Ordinary presence writes still work on those layouts. Writes with Rex metadata require the Python repair. |
| fleet_messages | legacy client_id/payload_hash/received_at additions are nullable, legacy reply_to lacks a foreign key. Metadata and sealed fields append in migration order. DDL and order differ. |
| fleet_message_principals | enrollment, roles, authorization and grant epoch additions. DDL and order differ. |
| nodes | v14/v4 test builders permit nullable original fields. DDL and nullability differ. |
| claim_retired_holders | v33 rename/rebuild recreates the current CHECK, key, retirement time and age indexes. No residual difference. |
| work_import_keys | unchanged/owner_node/refused additions. No residual difference in captured layouts. |
| work_events | seq addition. No residual difference in captured layouts. |
| work_links | adapter/owner/source_version additions change order and DDL. |
| fleet_events | producer addition retains NOT NULL DEFAULT empty string, unlike fresh with no default. Order and DDL differ. |
| fleet_event_subscriptions | generation addition retains its declared default. No residual difference in captured layouts. |
| fleet_read_snapshots | last_access repair retains NOT NULL DEFAULT 0, unlike fresh with no default. DDL differs. |
| fleet_questions | late-answer and desktop reply columns append. Order and DDL differ. Reply trigger is replaced by Python with current DDL. |
| agent_actions | destination_thread addition. No residual difference in captured layouts. |

All startup indexes and triggers are included in the repaired snapshots. Their
presence and DDL converge across the captured upgrades. This includes event,
claim expiry, lease, routing, message, question, paging, audit, policy and
Worklore indexes/triggers. CHECK constraints also converge, including the
retired-holder rebuild.

Python startup creates `events_node_received` on fresh and existing v51
databases. Rust accepts the layout before that additive repair and validates
the full definition whenever the index is present. The
[`events_node_received` deployment and rollback steps](../../../docs/runbooks/fleet-hub-proxmox.md#deploying-the-v51-machine-receipt-index)
cover older Rust binaries.

Schema v49 adds `fleet_findings` and `fleet_finding_grants` as required startup
tables, including their complete indexes and constraints. Rust proxies findings
until S12h and must accept these Python-owned objects after rollback. They have
no fresh/upgrade variants.

Schema v50 adds no DDL. The restore tool writes a claim recovery floor as a
`recovery` row of `hub_meta`, and claim generations are allocated as
`max(current, floor) + 1`. The bump makes a Python or Rust hub that predates
that rule refuse a restored file. S7's native claims must read the floor
before they allocate a generation.

Lazy families remain optional only by absence: work_edges, fleet_mcp_reports,
fleet_model_inventory_{observations,projections,aliases},
fleet_skill_{reports,review_drafts,review_events}, fleet_project_boards,
fleet_node_projects, fleet_node_project_snapshots, fleet_t3_observations,
fleet_policy_migration and the twelve fleet_policy_guard triggers.
Their indexes and complete structures remain mandatory when present. Fresh v51
leaves them absent; `lazy-v51.json` records the exact Python `ensure_schema`
statements and objects for each family, including the `memory_used` additive
column upgrade for a pre-memory `fleet_t3_observations` table. Lockstep
verifies the catalog recreates the exact `required.json` optional shapes,
covers every optional table and trigger not created at startup, and is
idempotent. Native Rust paths create `work_edges` on first edge write and the
model inventory family on first native inventory read; the managed front
pre-ensures all remaining proxied lazy families on their matched first-use
routes/actions for requests carrying a live bearer credential recognized by its
lookup before forwarding, including `work_edges` under `work=proxy` (with
Python's non-empty path-segment slash normalization) and model inventory under
`policy=proxy`/`inventory-ingest`/non-native paths, refreshes the maintenance
schema gate, and marks the request so Python skips local DDL only after
verifying the objects exist. Anonymous, browser-session-only, unclassified
paths, and standalone `--engine python` keep Python's on-demand DDL.
`fleet_policy_migration` (and its twelve guard
triggers) has no HTTP first-use route in this revision, so direct library
callers still run Python DDL. CI-node cache and fleet-export DDL belong to
separate databases.

`required.json` variants include the output of every subset of registered
additive columns repaired on a same-version v51 database (`repair_variants`),
so Rust's repair path accepts every layout Python's `_missing_additive_columns`
can produce.

Regenerate through `brigade work verify run`: run `capture_upgrades.py` from
the repository root for history captures (`--chains` for chain fixtures), `lockstep.py --generate` for the
contracts (including `repair-v51.json` and `lazy-v51.json`), and `inventory.py` for exact differences. Lockstep tests consume
recorded fixtures and compare against the reviewed contract, without updating it.
