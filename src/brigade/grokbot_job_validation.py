"""Validation primitives for private Grok Bot queue jobs."""

from __future__ import annotations

import re


WORKER_LABEL_RE = re.compile(r"^[a-z0-9-]{1,32}$")
REPOSITORY_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,98}$")


class GrokbotJobError(ValueError):
    """A rejected Grok Bot job request with a stable machine-readable reason."""

    def __init__(self, reason: str, *, action: str | None = None):
        self.reason = reason
        self.action = action
        super().__init__(reason)


def bounded_string(value: object, *, reason: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or "\x00" in value:
        raise GrokbotJobError(reason)
    return value


def validate_repository(value: object) -> None:
    repository = bounded_string(value, reason="invalid-repository", maximum=200)
    parts = repository.split("/")
    if len(parts) != 2 or not all(REPOSITORY_PART_RE.fullmatch(part) for part in parts):
        raise GrokbotJobError("invalid-repository")


def validate_memory_refs(value: object) -> list[dict[str, str]]:
    """The optional ``memory_refs`` envelope key (S25): at most five ``{scope, card_id, hash}`` references."""
    from .dispatch_memory import validate_refs

    try:
        return validate_refs(value)
    except ValueError:
        raise GrokbotJobError("invalid-memory-refs") from None
