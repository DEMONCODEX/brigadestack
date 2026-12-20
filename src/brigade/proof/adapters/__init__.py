"""Checker adapters for the Brigade Proof Engineering pack."""

from __future__ import annotations

from typing import Any

from .base import CheckerUnavailableError, ChecksSummary, CheckTargetResult, ProofAdapter

SUPPORTED_CHECKERS = ("kani", "lean4")

__all__ = [
    "CheckerUnavailableError",
    "ChecksSummary",
    "CheckTargetResult",
    "ProofAdapter",
    "SUPPORTED_CHECKERS",
    "get_adapter",
]


def get_adapter(checker_name: str) -> Any:
    """Return the adapter module for ``checker_name`` (``kani`` or ``lean4``)."""
    if checker_name == "kani":
        from . import kani

        return kani
    if checker_name == "lean4":
        from . import lean4

        return lean4
    raise ValueError(f"unsupported proof checker: {checker_name!r}")
