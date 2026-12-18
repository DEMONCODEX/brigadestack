"""Python side of the brigade-memory parity tests.

Run with the repository's Python (``.venv/bin/python``). Each subcommand
prints one JSON document that ``tests/parity.rs`` compares with the Rust
result. Nothing here writes outside the paths it is given.

    python_reference.py retrieval <repo-root>
    python_reference.py search <workspace> <query> <limit>
    python_reference.py lint <workspace> <handoff>...
    python_reference.py draft <workspace> <request.json>
    python_reference.py list <workspace>
    python_reference.py show <workspace> <id>
    python_reference.py search-status <workspace>
    python_reference.py recall <workspace> <cwd> <query>
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

FIXTURES = ("evals/memory-retrieval", "evals/memory-retrieval/identifiers")


def match_key(path: str, card_id: str) -> str:
    """A digest of one match's path and card id.

    The recorded fixture holds digests, not names, so the corpus's card names
    are not repeated in a second tracked file.
    """
    return hashlib.sha256(f"{path}\n{card_id}".encode()).hexdigest()[:16]


def retrieval(repo: Path) -> dict:
    from brigade.memory_cmd import search_cards_payload

    out = {}
    for fixture in FIXTURES:
        root = repo / fixture
        queries = json.loads((root / "queries.json").read_text(encoding="utf-8"))["queries"]
        rows = []
        for query in queries:
            payload = search_cards_payload(root, query["query"], limit=5)
            rows.append(
                {
                    "id": query["id"],
                    "query": query["query"],
                    "match_count": payload["match_count"],
                    "matches": [[match_key(m["path"], m["card_id"]), m["score"]] for m in payload["matches"]],
                }
            )
        out[fixture] = rows
    return out


def main(argv: list[str]) -> int:
    command, args = argv[0], argv[1:]
    if command == "retrieval":
        result = retrieval(Path(args[0]))
    elif command == "search":
        from brigade.memory_cmd import search_cards_payload

        result = search_cards_payload(Path(args[0]), args[1], limit=int(args[2]))
    elif command == "lint":
        from brigade.handoff_cmd.linting import lint_targets

        workspace = Path(args[0])
        result = [r.as_dict() for r in lint_targets(workspace, [Path(p) for p in args[1:]])]
    elif command == "draft":
        from brigade.handoff_cmd.drafts import build_draft

        request = json.loads(Path(args[1]).read_text(encoding="utf-8"))
        try:
            result = {"payload": build_draft(target=Path(args[0]), **request)}
        except ValueError as exc:
            problems = getattr(exc, "problems", None)
            result = {"refused": list(problems)} if problems is not None else {"invalid": str(exc)}
    elif command == "list":
        from brigade.handoff_cmd.drafts import draft_queue_payload

        result = draft_queue_payload(Path(args[0]).resolve())
    elif command == "show":
        from brigade.handoff_cmd.drafts import _find_draft

        draft, error = _find_draft(Path(args[0]).resolve(), args[1])
        result = {"draft": draft.as_dict() if draft else None, "error": error}
    elif command == "search-status":
        from brigade.memory_cmd import search_recall_status

        result = search_recall_status(Path(args[0]))
    elif command == "recall":
        from brigade.memory_hooks import recall_cards_payload

        result = recall_cards_payload(target=Path(args[0]), cwd=Path(args[1]), query=args[2])
    else:
        raise SystemExit(f"unknown command: {command}")
    json.dump(result, sys.stdout, ensure_ascii=False, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
