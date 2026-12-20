# brigade-fleet-client

The Rust port of the Brigade node identity and Fleet Hub client (package
`brigade-fleet-client`). It is a library. It reads and writes the files the
Python client does and speaks the same wire protocol, so a Python and a Rust
client can share one node identity, one `fleet.toml` and one hub. The hub is
unchanged.

The Python `brigade` CLI remains the working client. Nothing calls this crate
until the integrator wires it into `engines/brigade`.

## Module map

| Rust module | Python source | Covers |
|---|---|---|
| `node` | `node.py`, `localio.write_text_exclusive` | `.brigade/node.toml`: load, create once, never rewrite; `resolve_node_id` |
| `home` | `fleet_home_guard.py`, `load_fleet_settings` | `BRIGADE_HOME`, `fleet.toml`, token files and their permission checks |
| `transport` | `_hub_open`, `_run_with_deadline`, redirect handler | No proxy, same-origin GET redirects, one deadline, byte limits |
| `client` | `load_fleet_config` | `FleetClient`: one hub, its credentials, this node |
| `claims` | claim half of `fleet_client.py`, `fleet_claim_lifecycle.py` | `POST /claims` acquire, renew, release, inspect; admission retry; cleanup |
| `reads` | `fleet_client_read_pages.py`, `fetch_*`, `/nodes`, `/preference` | Paged `GET /status`, `/sessions`, `/claims`; node enrollment; one `/events` batch |
| `sessions` | `_post_session` | `POST /sessions` upsert and end |
| `messages` | `fleet_client_message_credentials.py`, `fleet_client_messages.py` | Message credential; `list`, `sent`, `count`, `identity`, `ack` |
| `policy` | `fleet_client_policy.py` | Policy reads, `resolve`, `work-next`, `place`, generic `POST /policy` |
| `worklore` | `worklore_client.py` | `/work` items, queues, events, ownership, attempts, links, edges |

## Use

The client is async and needs a Tokio runtime with time and IO enabled.

```rust
use brigade_fleet_client::{ClaimOptions, Env, FleetClient};

let env = Env::from_process();
let client = FleetClient::from_env(&env)?;
let admission = client.admit_claim("github.com/owner/repo", &ClaimOptions::default()).await;
if admission.decision.granted {
    // ... do the work, renewing every ClaimLease::renew_interval() ...
    client
        .release_confirmed_claim(
            "github.com/owner/repo",
            &admission.holder,
            &ClaimOptions::default(),
            admission.initial_acquire_uncertain,
            false,
        )
        .await;
}
```

## Failure modes

- A claim operation never returns an error. Its `ClaimDecision.reason` is a
  closed `ClaimReason` with the Python spelling (`held`, `missing`,
  `auth-failed`, `quota`, `hub-unavailable`, `lease-expired`, `stale-holder`,
  `stale-generation`, `claim-fence-refused`, and the nothing-was-sent reasons).
- Every other operation returns `FleetError`. `kind()` separates
  configuration, credential, timeout, connection, auth (401, 403), other 4xx,
  5xx and protocol failures. `is_retryable()` and `outcome_unknown()` say
  whether a resend can succeed and whether the hub may have applied the
  request.
- A policy operation returns `PolicyError` with the Python `CLIENT_ERROR_CODES`.
- No error, log line or `Debug` output contains a credential.

## Not ported

These stay Python-only. `FleetClient::post_policy` and
`FleetClient::work_request` reach any `/policy` action or `/work` route that
has no typed helper.

- The durable event spool, `fleet flush` and `report_event` receipts. `post_events` sends one batch and leaves durability to the caller.
- `repo_claim` as a context manager: the heartbeat thread, the claim-loss policy (`BRIGADE_FLEET_CLAIM_LOSS`), cancellation callbacks and the fallback to the local run lock. The crate supplies the pieces (`admit_claim`, `ClaimLease`, `renew_claim`, `release_confirmed_claim`, `release_orphan_claim`); the integrator owns the loop.
- Message send, reply, the offline message spool, `who`, `claims`, questions and `identity` with peers.
- Version 2 cloud task reports (`publish_task_session`); a version 2 `cloud_context` is refused with `task_report_unported`.
- Policy writes with typed helpers (preview, save, rollback, delegations, session prepare and acknowledge, reservations, telemetry, quota and inventory ingestion).
- Worklore campaigns, imports, execution links, required-check and merge-completion writes, link and edge deletion, and the bounded `path-scope-*` conflict details on a refusal.
- Browser enrollment, dashboard and admin views, cloud context APIs, Dot and grokbot, roster and placement UI, MCP and outbound hooks.
- `center_url` in `node.toml` is ignored on load and never written.
- Windows ACL checks. As in Python, token-file owner and mode checks apply on POSIX only.

## Tests

```bash
cargo test --locked -p brigade-fleet-client
```

`tests/mock_hub.rs` runs the client against a scripted HTTP server on a
loopback port. No test contacts a real hub.

`tests/python_parity.rs` cross-checks the node file and the message scope
against the Python client. It is opt-in:

```bash
BRIGADE_PARITY_PYTHON=$PWD/.venv/bin/python \
  cargo test --locked -p brigade-fleet-client --test python_parity -- --ignored
```
