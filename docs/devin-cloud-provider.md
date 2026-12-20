# Devin Cloud worker provider

`devin-cloud` is an optional cloud worker provider. Brigade launches Devin
sessions through the organization-scoped Devin API v3, tracks them in the
cloud registry beside `cursor-cloud` and `claude-cloud`, and holds a fleet
cloud lease for each launch. The default fleet deck admits up to two `devin`
leases (`cloud.providers.devin`). Nothing changes for other providers when Devin is
not configured.

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `DEVIN_API_KEY` | yes | Service-user key (`cog_...`). Needs `UseDevinSessions` to launch and read sessions. |
| `DEVIN_ORG_ID` | yes | Organization id in `org-...` form. |
| `DEVIN_API_BASE_URL` | no | Defaults to `https://api.devin.ai`. Plain `http://` is accepted only for loopback test servers. |

Set these in the environment or a secret manager. Never commit them, pass them
as CLI arguments, or write them to config files in a repository. With either
variable unset the provider reports `unconfigured` and makes no request. A
malformed value reports `bad-config`.

## Commands

```bash
brigade run cloud doctor --provider devin-cloud --json
brigade run cloud launch --provider devin-cloud --repo owner/repo \
  --label fix-flaky-test --prompt-file ./prompt.txt \
  [--devin-title "Fix flaky test"] [--devin-tag team-a] [--max-acu-limit 10] --json
brigade run cloud register --provider devin-cloud --session-id devin-<id> --label adopted [--repo owner/repo]
brigade run cloud adopt --provider devin-cloud --session-id https://app.devin.ai/sessions/<id>
brigade run cloud status --json
brigade run cloud sync --json
```

- `doctor` calls `GET /v3/self` and checks that the key belongs to
  `DEVIN_ORG_ID`: a service user's `org_id`, or a personal access token's
  `devin_sessions_org_id`, must equal it exactly. A missing or null org, or an
  unknown principal type, fails. It does not read session inventory. `canary` probes
  the key the same way and reads registered sessions. Neither creates a session.
- `launch` reads the private prompt file (a regular file, not a symlink, owned
  by the current user, not group- or world-writable, at most 64 KiB of
  UTF-8), admits a
  fleet cloud lease, then calls `POST /v3/organizations/{org_id}/sessions` with
  `prompt`, `repos`, optional `title`, `tags` and `max_acu_limit`. The prompt
  is sent to Devin and kept nowhere else: launch JSON, the registry and errors
  carry only its `sha256` hash.
- `--devin-title`, `--devin-tag` and `--max-acu-limit` apply only to
  `devin-cloud`; `--auto-create-pr` and `--branch` are refused for it. At most
  9 `--devin-tag` values are accepted, because Devin allows 10 tags and one is
  the launch tag; the `brigade-launch-` prefix is reserved.
- Without `--json`, a failed launch prints any `task_id`, `session_url` and
  `launch_tag` to stderr after the error, so an `uncertain` launch can still be
  found and adopted. A successful launch prints the session URL.
- `register` and `adopt` take the session as `--session-id` or `--task-id`,
  and accept `devin-<id>`, the bare id or an
  `https://app.devin.ai/sessions/<id>` URL. Re-registering the same session is
  a no-op.

## Lifecycle

```mermaid
flowchart LR
  A[launch] -->|admit lease| B[POST sessions]
  B -->|HTTP error| R[release lease: submit-failed]
  B -->|timeout or bad body| U[hold lease: uncertain]
  B -->|session_id| C[bind lease + register]
  C --> D[status / sync: GET session]
  D -->|new, claimed, running, resuming| E[renew lease]
  D -->|exit, error, suspended, running+finished| F[release lease]
  D -->|trusted PR URL| G[GitHub PR classification]
```

Devin `status` and `status_detail` map to Brigade states: `new` to
`creating`, `claimed` to `claimed`, `running` and `resuming` to `running`,
`running` with `finished` to `finished`, `exit` to `finished`, `error` to
`error`, `suspended` to `interrupted`, or `failed` for quota, credit and
contract limits. Unknown values stay unknown and are neither renewed nor
released.

## Safety

- Session ids, organization ids, repositories, titles, tags and ACU limits
  are validated before any hub or provider call.
- Pull request URLs are kept only when they are canonical
  `https://github.com/owner/repo/pull/<n>` URLs, and only for the registered
  repository when one is bound. Session URLs are rebuilt from the session id,
  never copied from responses.
- Each response must arrive within the request deadline in total — DNS,
  connect, TLS, request/response headers, redirects and body — not per
  socket read, and at most 256 KiB is read.
- Errors carry a fixed reason (`auth-failure`, `not-found`, `rate-limited`,
  `provider-error`, `transport-failure`, `bad-response`, `bad-config`) and
  never the key, the Authorization header, the prompt or a response body.
- A POST that times out or returns a malformed body is ambiguous. The lease is
  held and the result is `uncertain` with a unique `brigade-launch-<hex>` tag
  that was sent with the session, so the operator can find and adopt it.

## Limitations and follow-ups

- The v3 API exposes no idempotency key for session creation, so Brigade
  tags each launch instead of retrying it. An adopt-by-launch-tag helper is a
  follow-up.
- Devin reports pull requests, not branches. Brigade learns a session branch
  from the GitHub PR head once a trusted PR URL appears.
- `send_message` and `archive_session` exist in the adapter for later
  conductor use and are not exposed as CLI commands.
- Status reads only registered sessions (at most 100 per pass, newest
  first) and does not list the whole organization. Registered sessions
  beyond the newest 100 are not polled; rotating through them across runs
  with saved state is a follow-up.
- PR landing is read from the workspace repository's GitHub inventory; a
  Devin PR in another repository is not followed.
