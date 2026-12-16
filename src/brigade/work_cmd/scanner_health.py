"""Scanner receipts, sweeps, schedule planning, due checks, and health diagnostics."""

from __future__ import annotations

import json
import os
import stat

from datetime import datetime
from pathlib import Path
from typing import Any

from . import constants, helpers, ledger as ledger_mod, config as config_mod
from .scanner_platform import require_scanner_descriptor_operations as _require_scanner_descriptor_operations
from . import scanner_execution as execution_mod


def _list_scanner_run_ids(root: int, target: Path) -> list[str]:
    """List run directory names through a held fd when the platform supports it."""
    if os.listdir in getattr(os, "supports_fd", set()):
        names = os.listdir(root)
    else:
        names = [entry.name for entry in helpers._scanner_runs_root(target).iterdir()]
    return [name for name in names if isinstance(name, str)]


def _read_scanner_receipt_at(target: Path, root: int, run_id: str, *, path: Path) -> dict[str, Any] | None:
    """Read one receipt through the anchored runs descriptor."""
    run = -1
    receipt = -1
    try:
        run = ledger_mod._dirfd_open_dir(root, run_id)
        opened_run = os.fstat(run)
        named_run_fd = ledger_mod._dirfd_open_dir(root, run_id)
        try:
            named_run = os.fstat(named_run_fd)
        finally:
            os.close(named_run_fd)
        if not stat.S_ISDIR(opened_run.st_mode) or (opened_run.st_dev, opened_run.st_ino) != (
            named_run.st_dev,
            named_run.st_ino,
        ):
            return None
        ledger_mod._validate_verifier_owned_directory(
            target,
            components=(".brigade", "scanners", "runs", run_id),
            directory=run,
        )
        receipt = ledger_mod._dirfd_open_file(
            run, "receipt.json", execution_mod._scanner_run_file_open_flags(write=False)
        )
        before = os.fstat(receipt)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            return None
        chunks: list[bytes] = []
        while chunk := os.read(receipt, 64 * 1024):
            chunks.append(chunk)
        after = os.fstat(receipt)
        if (before.st_dev, before.st_ino, before.st_mode, before.st_nlink) != (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_nlink,
        ):
            return None
        execution_mod._validate_scanner_run_directory(
            execution_mod._ScannerRunDirectoryAuthority(root=root, directory=run, run_id=run_id)
        )
        ledger_mod._validate_verifier_owned_directory(
            target,
            components=(".brigade", "scanners", "runs", run_id),
            directory=run,
        )
        payload = b"".join(chunks)
        named_receipt = ledger_mod._dirfd_stat(run, "receipt.json")
        if (
            not stat.S_ISREG(named_receipt.st_mode)
            or named_receipt.st_nlink != 1
            or (named_receipt.st_dev, named_receipt.st_ino, named_receipt.st_mode, named_receipt.st_nlink)
            != (after.st_dev, after.st_ino, after.st_mode, after.st_nlink)
        ):
            return None
        execution_mod._validate_scanner_run_file(run, "receipt.json", receipt)
        ledger_mod._validate_verifier_owned_file(
            target,
            components=(".brigade", "scanners", "runs", run_id, "receipt.json"),
            descriptor=receipt,
            data=payload,
        )
        data = json.loads(payload)
        if not isinstance(data, dict) or data.get("run_id") != run_id:
            return None
        data.setdefault("path", str(path))
        return data
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    finally:
        if receipt != -1:
            os.close(receipt)
        if run != -1:
            os.close(run)


def _scanner_read_receipt(path: Path) -> dict[str, Any] | None:
    """Compatibility reader that still requires the runs-root authority anchor."""
    run_path = path.parent if path.name == "receipt.json" else path
    try:
        target = run_path.parents[3]
    except IndexError:
        return None
    try:
        root = execution_mod._open_scanner_runs_directory(target, create=False)
    except OSError:
        return None
    try:
        return _read_scanner_receipt_at(target, root, run_path.name, path=run_path)
    finally:
        os.close(root)


def _scanner_receipt_collection(target: Path) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        root = execution_mod._open_scanner_runs_directory(target, create=False)
    except OSError:
        return [], []
    try:
        valid: list[dict[str, Any]] = []
        malformed: list[str] = []
        for run_id in _list_scanner_run_ids(root, target):
            if not isinstance(run_id, str):
                continue
            if not execution_mod._scanner_runs_directory_is_bound(target, (run_id,)):
                continue
            path = helpers._scanner_runs_root(target) / run_id
            receipt = _read_scanner_receipt_at(target, root, run_id, path=path)
            if receipt is None:
                malformed.append(run_id)
            else:
                valid.append(receipt)
        return valid, malformed
    finally:
        os.close(root)


def _scanner_receipts(target: Path) -> list[dict[str, Any]]:
    valid, _malformed = _scanner_receipt_collection(target)
    valid.sort(key=lambda item: str(item.get("started_at") or item.get("run_id") or ""), reverse=True)
    return valid


def _scanner_read_sweep(path: Path) -> dict[str, Any] | None:
    report = path / "sweep.json" if path.is_dir() else path
    if not report.is_file():
        return None
    try:
        data = json.loads(report.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    data.setdefault("path", str(report.parent))
    return data


def _scanner_sweeps(target: Path) -> list[dict[str, Any]]:
    root = helpers._scanner_sweeps_root(target)
    if not root.is_dir():
        return []
    sweeps = [_scanner_read_sweep(path) for path in root.iterdir() if path.is_dir()]
    valid = [item for item in sweeps if isinstance(item, dict)]
    valid.sort(key=lambda item: str(item.get("started_at") or item.get("sweep_id") or ""), reverse=True)
    return valid


def _scanner_latest_sweep(target: Path) -> dict[str, Any] | None:
    sweeps = _scanner_sweeps(target)
    return sweeps[0] if sweeps else None


def _scanner_latest_success(target: Path, scanner_id: str) -> dict[str, Any] | None:
    for receipt in _scanner_receipts(target):
        if (
            receipt.get("scanner_id") == scanner_id
            and receipt.get("status") == "completed"
            and receipt.get("exit_code") == 0
        ):
            return receipt
    return None


def _scanner_stale_hours(cadence: str) -> float:
    """Return the freshness WARN threshold for a scanner cadence."""
    value = (cadence or "").strip()
    if value.startswith("weekly@"):
        return float(constants.SCANNER_WEEKLY_STALE_HOURS)
    return float(constants.SCANNER_OUTPUT_STALE_HOURS)


def _scanner_is_due(target: Path, scanner: dict[str, Any], *, now: datetime | None = None) -> bool:
    now = now or helpers._now()
    scanner_id = str(scanner.get("id") or "")
    latest = _scanner_latest_success(target, scanner_id)
    if latest is None:
        return True
    started = helpers._parse_iso_datetime(latest.get("completed_at") or latest.get("started_at"))
    if started is None:
        return True
    cadence = str(scanner.get("cadence") or "")
    if cadence.startswith("hourly@"):
        return (now - started).total_seconds() >= 3600
    if cadence.startswith("daily@"):
        return now.date() > started.date()
    if cadence.startswith("weekly@"):
        return (now - started).total_seconds() >= 7 * 24 * 3600
    return False


def _scanner_due_items(target: Path, scanners: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [scanner for scanner in scanners if scanner.get("enabled", True) and _scanner_is_due(target, scanner)]


def _scanner_running_receipts(target: Path) -> list[dict[str, Any]]:
    return [receipt for receipt in _scanner_receipts(target) if receipt.get("status") == "running"]


def _scanner_plan_payload(target: Path) -> dict[str, Any]:
    target = target.expanduser().resolve()
    scanners, errors = config_mod._load_scanner_config(target)
    enabled = [scanner for scanner in scanners if scanner.get("enabled", True)]
    planned: list[dict[str, Any]] = []
    for scanner in enabled:
        start = config_mod._scanner_start_minute(str(scanner.get("cadence", "")))
        if start is None:
            continue
        duration = config_mod._scanner_duration_minutes(scanner)
        planned.append(
            {
                "id": scanner.get("id"),
                "source": scanner.get("source"),
                "command": scanner.get("command"),
                "cadence": scanner.get("cadence"),
                "start_minute": start,
                "start": config_mod._format_clock_minutes(start),
                "duration_minutes": duration,
                "end": config_mod._format_clock_minutes(start + duration),
                "conflict_window": scanner.get("conflict_window"),
                "output_path": scanner.get("output_path"),
                "import_path": scanner.get("import_path"),
                "import_format": scanner.get("import_format", "jsonl") if scanner.get("import_path") else None,
            }
        )
    planned.sort(key=lambda item: int(item.get("start_minute", 0)))

    conflicts: list[dict[str, Any]] = []
    for index, left in enumerate(planned):
        left_start = int(left["start_minute"])
        left_end = left_start + int(left["duration_minutes"])
        left_window = config_mod._scanner_window_minutes(str(left.get("conflict_window") or ""))
        for right in planned[index + 1 :]:
            right_start = int(right["start_minute"])
            right_end = right_start + int(right["duration_minutes"])
            right_window = config_mod._scanner_window_minutes(str(right.get("conflict_window") or ""))
            if left_start < right_end and right_start < left_end:
                conflicts.append({"type": "run_overlap", "scanners": [left["id"], right["id"]]})
            if left_window and right_window and left_window[0] < right_window[1] and right_window[0] < left_window[1]:
                conflicts.append({"type": "window_overlap", "scanners": [left["id"], right["id"]]})
            if abs(right_start - left_start) < 15:
                conflicts.append({"type": "clustered_runs", "scanners": [left["id"], right["id"]]})

    suggestions: list[dict[str, Any]] = []
    next_start: int | None = None
    for item in planned:
        current = int(item["start_minute"])
        suggested = current if next_start is None else max(current, next_start)
        cadence_value = str(item.get("cadence", ""))
        if cadence_value.startswith("daily@"):
            suggested_cadence = f"daily@{config_mod._format_clock_minutes(suggested)}"
        elif cadence_value.startswith("weekly@"):
            suggested_cadence = f"weekly@{config_mod._format_clock_minutes(suggested)}"
        else:
            suggested_cadence = f"hourly@{suggested % 60:02d}"
        suggestions.append(
            {
                "id": item["id"],
                "current": item["cadence"],
                "suggested_start": config_mod._format_clock_minutes(suggested),
                "suggested_cadence": suggested_cadence,
            }
        )
        next_start = suggested + 15

    return {
        "target": str(target),
        "config_path": str(helpers._scanner_config_path(target)),
        "valid": not errors,
        "errors": errors,
        "scanners": scanners,
        "planned": planned,
        "conflicts": conflicts,
        "suggestions": suggestions,
    }


def _required_scanner_ids(target: Path) -> tuple[str, ...]:
    """Required local-producer scanner ids for this target.

    chat-memory-sweep only matters when the repo actually has an enabled chat
    surface. A code repo with every surface disabled (or no chat-surfaces.toml
    at all) has nothing to sweep, so it should not be nagged to enable it.
    """
    from .. import chat_cmd

    surfaces = chat_cmd.health(target).get("surfaces")
    surfaces = surfaces if isinstance(surfaces, list) else []
    chat_active = any(isinstance(surface, dict) and surface.get("enabled") for surface in surfaces)
    return tuple(
        scanner_id for scanner_id in constants.SCANNER_REQUIRED_IDS if scanner_id != "chat-memory-sweep" or chat_active
    )


def _scanner_health(target: Path) -> dict[str, Any]:
    target = target.expanduser().resolve()
    plan = _scanner_plan_payload(target)
    scanners = plan["scanners"] if isinstance(plan.get("scanners"), list) else []
    checks: list[dict[str, Any]] = []
    if not helpers._scanner_config_path(target).is_file():
        checks.append(
            {
                "status": constants.WARN,
                "name": "scanner_config",
                "detail": f"missing, run `brigade work scanners init --target {target}`",
            }
        )
    elif plan.get("valid"):
        checks.append({"status": constants.OK, "name": "scanner_config", "detail": plan["config_path"]})
    else:
        checks.append({"status": constants.FAIL, "name": "scanner_config", "detail": "; ".join(plan.get("errors", []))})

    by_id = {scanner.get("id"): scanner for scanner in scanners if isinstance(scanner, dict)}
    required_ids = _required_scanner_ids(target)
    missing_required = [scanner_id for scanner_id in required_ids if scanner_id not in by_id]
    disabled_required = [
        scanner_id
        for scanner_id in required_ids
        if isinstance(by_id.get(scanner_id), dict) and not by_id[scanner_id].get("enabled", True)
    ]
    if missing_required or disabled_required:
        detail_parts = []
        if missing_required:
            detail_parts.append(f"missing={','.join(missing_required)}")
        if disabled_required:
            detail_parts.append(f"disabled={','.join(disabled_required)}")
        checks.append({"status": constants.WARN, "name": "scanner_required", "detail": "; ".join(detail_parts)})
    else:
        checks.append(
            {"status": constants.OK, "name": "scanner_required", "detail": "required local producers are enabled"}
        )

    bad_commands = []
    for scanner in scanners:
        if not scanner.get("enabled", True):
            continue
        _, blocker = config_mod._scanner_argv(str(scanner.get("command") or ""))
        if blocker is not None:
            bad_commands.append(str(scanner.get("id")))
    if bad_commands:
        checks.append({"status": constants.WARN, "name": "scanner_commands", "detail": ", ".join(bad_commands)})
    else:
        checks.append(
            {"status": constants.OK, "name": "scanner_commands", "detail": "enabled scanner commands are resolvable"}
        )

    stale_outputs: list[str] = []
    missing_outputs: list[str] = []
    now = helpers._now() if scanners else None
    for scanner in scanners:
        if not scanner.get("enabled", True):
            continue
        output = scanner.get("output_path")
        if not isinstance(output, str) or not output.strip():
            continue
        path = Path(output).expanduser()
        path = path if path.is_absolute() else target / path
        if not path.exists():
            missing_outputs.append(str(scanner.get("id")))
            continue
        if now is None:
            continue
        age_hours = (now.timestamp() - path.stat().st_mtime) / 3600
        if age_hours > _scanner_stale_hours(str(scanner.get("cadence") or "")):
            stale_outputs.append(f"{scanner.get('id')}={age_hours:.1f}h")
    if missing_outputs or stale_outputs:
        parts = []
        if missing_outputs:
            parts.append(f"missing={','.join(missing_outputs)}")
        if stale_outputs:
            parts.append(f"stale={','.join(stale_outputs)}")
        checks.append({"status": constants.WARN, "name": "scanner_outputs", "detail": "; ".join(parts)})
    else:
        checks.append(
            {"status": constants.OK, "name": "scanner_outputs", "detail": "enabled scanner outputs exist and are fresh"}
        )

    conflicts = plan.get("conflicts") if isinstance(plan.get("conflicts"), list) else []
    if conflicts:
        rendered = ", ".join(
            f"{item.get('type')}:{'/'.join(str(v) for v in item.get('scanners', []))}" for item in conflicts[:5]
        )
        checks.append({"status": constants.WARN, "name": "scanner_schedule", "detail": rendered})
    elif plan.get("valid"):
        checks.append({"status": constants.OK, "name": "scanner_schedule", "detail": "no scanner schedule conflicts"})

    try:
        _require_scanner_descriptor_operations()
    except OSError as exc:
        checks.append({"status": constants.WARN, "name": "scanner_descriptor_operations", "detail": str(exc)})
        descriptor_operations_available = False
    else:
        descriptor_operations_available = True

    if descriptor_operations_available:
        try:
            runs_root_state = execution_mod._bind_released_unbound_scanner_runs_root(target)
        except OSError as exc:
            checks.append({"status": constants.FAIL, "name": "scanner_runs_root", "detail": str(exc)})
        else:
            if runs_root_state == "repaired":
                checks.append(
                    {
                        "status": constants.OK,
                        "name": "scanner_runs_root",
                        "detail": "bound released pre-authority runs root",
                    }
                )
            elif runs_root_state == "bound":
                checks.append(
                    {
                        "status": constants.OK,
                        "name": "scanner_runs_root",
                        "detail": "bound to this workspace",
                    }
                )

    receipts, malformed_receipts = _scanner_receipt_collection(target) if descriptor_operations_available else ([], [])
    receipts.sort(key=lambda item: str(item.get("started_at") or item.get("run_id") or ""), reverse=True)
    if malformed_receipts:
        checks.append(
            {"status": constants.FAIL, "name": "scanner_run_receipts", "detail": ", ".join(malformed_receipts[:5])}
        )

    running = [receipt for receipt in receipts if receipt.get("status") == "running"]
    if running:
        checks.append(
            {
                "status": constants.WARN,
                "name": "scanner_runs_running",
                "detail": ", ".join(str(item.get("run_id")) for item in running[:5]),
            }
        )

    recent_failed = [receipt for receipt in receipts if receipt.get("status") == "failed" or receipt.get("timed_out")][
        :5
    ]
    if recent_failed:
        rendered = ", ".join(f"{item.get('scanner_id')}:{item.get('run_id')}" for item in recent_failed)
        checks.append({"status": constants.WARN, "name": "scanner_runs_failed", "detail": rendered})
    elif receipts:
        checks.append({"status": constants.OK, "name": "scanner_runs_failed", "detail": "none"})

    missing_logs = []
    for receipt in receipts[:20]:
        for key in ("stdout_path", "stderr_path"):
            value = receipt.get(key)
            if isinstance(value, str) and value and not Path(value).is_file():
                missing_logs.append(f"{receipt.get('run_id')}:{key}")
    if missing_logs:
        checks.append({"status": constants.WARN, "name": "scanner_run_logs", "detail": ", ".join(missing_logs[:5])})
    elif receipts:
        checks.append({"status": constants.OK, "name": "scanner_run_logs", "detail": "receipt logs exist"})

    stale_successes: list[str] = []
    if descriptor_operations_available and scanners:
        now = helpers._now()
        for scanner in scanners:
            if not scanner.get("enabled", True):
                continue
            latest_success = _scanner_latest_success(target, str(scanner.get("id") or ""))
            if latest_success is None:
                continue
            completed = helpers._parse_iso_datetime(
                latest_success.get("completed_at") or latest_success.get("started_at")
            )
            if completed is None:
                stale_successes.append(str(scanner.get("id")))
                continue
            age_hours = (now - completed).total_seconds() / 3600
            if age_hours > _scanner_stale_hours(str(scanner.get("cadence") or "")):
                stale_successes.append(f"{scanner.get('id')}={age_hours:.1f}h")
    if stale_successes:
        checks.append(
            {"status": constants.WARN, "name": "scanner_runs_stale", "detail": ", ".join(stale_successes[:5])}
        )
    elif receipts and plan.get("valid"):
        checks.append({"status": constants.OK, "name": "scanner_runs_stale", "detail": "none"})

    due = _scanner_due_items(target, scanners) if descriptor_operations_available else []
    if descriptor_operations_available:
        if due:
            checks.append(
                {
                    "status": constants.WARN,
                    "name": "scanner_runs_due",
                    "detail": ", ".join(str(item.get("id")) for item in due[:5]),
                }
            )
        elif plan.get("valid"):
            checks.append({"status": constants.OK, "name": "scanner_runs_due", "detail": "none"})

    from .. import scanner_isolation

    isolation_status, _isolation_name, isolation_detail = scanner_isolation.doctor_check()
    mapped = {
        "OK": constants.OK,
        "WARN": constants.WARN,
        "FAIL": constants.FAIL,
        "MANUAL": constants.WARN,
    }.get(isolation_status, constants.WARN)
    checks.append({"status": mapped, "name": "scanner_isolation", "detail": isolation_detail})

    next_run = plan.get("planned", [None])[0] if plan.get("planned") else None
    latest_run = receipts[0] if receipts else None
    return {
        "target": str(target),
        "config_path": str(helpers._scanner_config_path(target)),
        "checks": checks,
        "plan": plan,
        "next_run": next_run,
        "latest_run": latest_run,
        "due": due,
    }


def _scanner_sweep_health(target: Path) -> dict[str, Any]:
    # ``work_cmd.sweeps`` on the package is the historical callable, not
    # this submodule, and scanners/sweeps import each other. Load the
    # module object directly so the binding survives the circular import.
    import importlib

    sweeps_mod = importlib.import_module(".sweeps", __package__)
    target = target.expanduser().resolve()
    checks: list[dict[str, Any]] = []
    latest = _scanner_latest_sweep(target)
    due = _scanner_health(target).get("due")
    due_count = len(due) if isinstance(due, list) else 0
    review: dict[str, Any] | None = None
    if latest is None:
        checks.append({"status": constants.WARN, "name": "scanner_sweeps", "detail": "none, run `brigade work sweep`"})
    else:
        status = str(latest.get("status") or "unknown")
        if status == "failed":
            checks.append({"status": constants.WARN, "name": "scanner_sweep_failed", "detail": latest.get("sweep_id")})
        else:
            checks.append(
                {
                    "status": constants.OK,
                    "name": "scanner_sweep_latest",
                    "detail": f"{latest.get('sweep_id')} [{status}]",
                }
            )
        completed = helpers._parse_iso_datetime(latest.get("completed_at") or latest.get("started_at"))
        if completed is not None:
            age_hours = (helpers._now() - completed).total_seconds() / 3600
            if age_hours > constants.SCANNER_SWEEP_STALE_HOURS:
                checks.append(
                    {
                        "status": constants.WARN,
                        "name": "scanner_sweep_stale",
                        "detail": f"{latest.get('sweep_id')}={age_hours:.1f}h",
                    }
                )
        review, _ = sweeps_mod._sweep_review_payload(target, str(latest.get("sweep_id") or "latest"))
        if isinstance(review, dict):
            checks.extend(review["issues"])
    return {
        "target": str(target),
        "sweeps_root": str(helpers._scanner_sweeps_root(target)),
        "latest": latest,
        "checks": checks,
        "due_count": due_count,
        "suggested_command": "brigade work sweep" if due_count else None,
        "review": {
            "top_pending_import": review.get("top_pending_import") if isinstance(review, dict) else None,
            "issue_count": len(review.get("issues", [])) if isinstance(review, dict) else 0,
            "issues": review.get("issues", []) if isinstance(review, dict) else [],
        },
    }


def _scanner_health_issue_records(target: Path) -> list[dict[str, Any]]:
    health = _scanner_health(target)
    records: list[dict[str, Any]] = []
    for check in health["checks"]:
        if check.get("status") == constants.OK:
            continue
        name = str(check.get("name"))
        detail = str(check.get("detail"))
        records.append(
            {
                "text": f"Repair scanner health issue {name}: {detail}",
                "kind": "task",
                "source": "scanner-health",
                "type": "workflow",
                "priority": "normal",
                "template": "bugfix",
                "acceptance": [f"`brigade work scanners doctor` no longer reports {name}."],
                "metadata": {
                    "scanner_health_check": name,
                    "scanner_health_status": check.get("status"),
                    "scanner_health_detail": detail,
                    "source_item_key": f"scanner-health:{name}",
                    "source_fingerprint": helpers._stable_hash({"name": name, "detail": detail}),
                },
            }
        )
    return records


def _scanner_source_map(target: Path) -> dict[str, dict[str, Any]]:
    scanners, errors = config_mod._load_scanner_config(target)
    if errors:
        return {}
    by_source: dict[str, dict[str, Any]] = {}
    for scanner in scanners:
        for key in ("source", "id"):
            value = scanner.get(key)
            if isinstance(value, str) and value.strip():
                by_source[value.strip()] = scanner
    return by_source
