"""Grok Bot queue authority marker and shared queue defaults."""

from __future__ import annotations


import json


from pathlib import Path


AUTHORITY_SCHEMA = "brigade.grokbot.authority.v1"


AUTHORITY_MARKER_NAME = "authority.json"


def hub_authority(target: Path | None = None) -> bool:
    """True when Fleet Hub is the sole queue authority.

    A local authority marker is irreversible: once written, a hub outage or
    missing URL cannot fall back to local lifecycle.
    """
    if target is not None and authority_marker_present(target):
        return True
    try:
        from . import fleet_client_grokbot

        return fleet_client_grokbot.hub_configured()
    except Exception:
        return True


def authority_marker_path(target: Path) -> Path:
    return Path(target).expanduser() / ".brigade" / "cloud" / "grokbot" / AUTHORITY_MARKER_NAME


def authority_marker_present(target: Path) -> bool:
    path = authority_marker_path(target)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return True
    return isinstance(payload, dict) and payload.get("schema") == AUTHORITY_SCHEMA


DEFAULT_QUEUE_TTL_SECONDS = 86400
