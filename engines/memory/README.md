# brigade-memory

Local memory search and handoff core for BrigadeStack, in Rust. It is the
first port of the Python local daily path and reads and writes the same files
at the same paths, so Python and Rust can work on one workspace with no
migration.

This is a library crate with no binary. `engines/brigade` will wire it under
`brigade memory` and `brigade handoff` in a later change. Until then the
Python CLI is unchanged.

## API

| Operation | Rust | Python |
| --- | --- | --- |
| Card discovery | `cards::discover`, `cards::load_search_fields` | `memory_cmd._card_paths`, `search_card_fields` |
| Front matter | `frontmatter::Frontmatter`, `pytext::front_matter` | `memory_cmd._front_matter`, `frontmatter_literal.py` |
| Card id and aliases | `identity::card_identity` | `card_identity.py` |
| Care config | `config::load_config` | `memory_cmd.load_config`, `MemoryCareConfig` |
| BM25 | `bm25::rank`, `bm25::card_text`, `pytext::ranking_text` | `memory_bm25.py` |
| `memory search` | `search::search_cards` (pure), `search::search` (also logs) | `memory_cmd.search_cards_payload`, `search` |
| Search log and follow-up rate | `search_log::record_search`, `record_recall`, `search_recall_status` | `memory_cmd` search log, `memory_recall_log.py`, `memory_search_diagnostics.py` |
| `memory recall` | `recall::recall_cards`, `recall::recall` | `memory_hooks.recall_cards_payload` |
| Citation manifest | `citations::load_manifest` | `memory_citations` manifest validation |
| Anchor stripping | `strip_anchors`, `is_anchor_id` | `memory_claim_blocks.py` |
| Handoff sections | `handoff::sections` | `handoff_cmd/issue_ops.py`, `handoff_content.py` |
| Content rules | `handoff::rules` | `handoff_ingest_rules.py`, `memory_hub_import.derive_card_id` |
| Readability | `handoff::scan_standalone_readability` | `handoff_cmd/readability.py` |
| `handoff lint` | `handoff::lint_text`, `lint_file`, `lint_paths` | `handoff_cmd/linting.py`, `handoff_card_overlap.py` |
| `handoff draft` | `handoff::build_draft` | `handoff_cmd/drafts.build_draft`, `handoff_publish.py` |
| `handoff list`, `show` | `handoff::list_drafts`, `show_draft`, `find_draft` | `handoff_cmd/drafts.py` |
| Ingest receipts | `handoff::ingest_receipts` | `drafts._ingest_receipts`, `_normalize_ingest_receipt` |
| Source config | `handoff::queue::load_sources` | `handoff_cmd/sources.py` |

Result types have `to_json()` for the Python JSON payload and, where the CLI
prints text, `to_text()`. Errors are `Error::Invalid` (exit 2 in Python),
`Error::NotFound` (exit 1), `Error::DraftRefused` and `Error::Io`.

## Files

| Path | Format | Access |
| --- | --- | --- |
| `memory/cards/**/*.md` (not `memory/cards/decay`) | Markdown with front matter | read |
| `.brigade/memory-care.toml` | TOML | read |
| `.brigade/memory/search-log.jsonl` | JSONL, newest 500 records | read, append |
| `.brigade/memory/search-log-key` | 64 hex characters, mode 0600 | read, create |
| `<harness>/memory-handoffs/*.md` such as `.codex/memory-handoffs` | Markdown, `## ` sections | read, create |
| `.brigade/handoffs/origins/<sha256 of path>.json` | JSON | create |
| `.brigade/handoff-sources.json` | JSON | read |
| `.brigade/handoffs/ingest-runs/*.json` | JSON | read |
| `.brigade/handoffs/archive.jsonl` | JSONL | read |

Local search keeps no index: like Python, it rebuilds BM25 in memory on each
call. Nothing here uses SQLite.

## Bounds

A card over 8 MiB is skipped and named in `SearchPayload::oversized`; Python
reads cards unbounded. Handoffs are read up to 1 MiB and state files up to
16 MiB. Front matter literals are limited to 16,384 characters and 32 levels.
Recall caps the query at 256 characters and the result at 5 matches.

## Differences from Python

- Every Rust draft gets the unsigned origin sidecar (`"unstamped": true`).
  Python signs the origin of a draft written inside an attested agent
  session; that signing is not ported, so a Rust draft always waits for
  review.
- `handoff::list_drafts` is read-only. Python's `handoff list` also rewrites
  `archive.jsonl` when a receipt changes an archived record.
- `DraftQueue::checks` omits `handoff_draft_missing_source_import` and
  `handoff_draft_changed_source_fingerprint`, which cross-check `work`
  imports.
- Lint checks a no-card handoff's target document itself. Python first asks
  `instruction_overflow.route` whether ingest would send the append to an
  overflow card under `memory/cards/instructions/`, and reports that card's
  problem instead. The instruction inventory behind that routing is not
  ported, so Rust refuses a symlinked `USER.md` that Python would route, and
  does not see a blocked overflow card.
- The content guard option of `handoff draft` and the prompt-injection scan
  of a preference replacement are not ported.

## Not ported

- Hub-hosted memory and the hub mirror, embeddings and hybrid search.
- `memory search --archived` and `--repair-citations`, and citation
  verification against git revisions.
- Memory care: scan, lint, decay, lifecycle, scheduling, reflect and verify
  auto-apply.
- The MCP server and the hook installers.
- `handoff ingest`, `closeout`, `archive`, `migrate`, `doctor`, `rescue`,
  worktree sweeps and near-duplicate detection at ingest.

## Tests

```bash
cargo test --locked -p brigade-memory
```

`tests/parity.rs` checks ranking against the repository's retrieval fixtures
using results recorded from Python in `tests/fixtures/retrieval-expected.json`.
Its `live_*` tests run the Python package beside the Rust crate on temporary
workspaces. They use `BRIGADE_PARITY_PYTHON`, or `.venv/bin/python` in the
repository, and pass with a notice when neither exists. To record the
fixture again:

```bash
python engines/memory/tests/parity/python_reference.py retrieval . \
  | python -m json.tool --indent 1 --sort-keys --no-ensure-ascii \
  > engines/memory/tests/fixtures/retrieval-expected.json
```
