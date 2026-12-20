"""Brigade Proof Engineering pack."""

from __future__ import annotations

from pathlib import Path


def core_station_checks(target: Path) -> list[tuple[str, str, str]]:
    """Proof checks for ``brigade doctor``; empty unless a policy exists."""
    from .doctor import doctor_checks, policy_present

    if not policy_present(target):
        return []
    return doctor_checks(target, probe_toolchain=False)
