"""Scanner config publishing, CLI entrypoints, and run selection orchestration."""

from __future__ import annotations

import json
import os
import stat
import sys

from pathlib import Path
from typing import Any
from uuid import uuid4

from .. import dogfood_cmd
from ..install import apply_gitignore
from . import constants, helpers, inbox_lock, ledger as ledger_mod, config as config_mod
from .inbox_lock import (
    inbox_writer_lock as _scanner_inbox_writer_lock,
    scanner_inbox_run_lock as _scanner_inbox_run_lock,
)
from .scanner_platform import require_scanner_descriptor_operations as _require_scanner_descriptor_operations
from . import scanner_execution as execution_mod
from . import scanner_inbox as inbox_mod
from . import scanner_imports as imports_mod
from . import scanner_health as health_mod


def _open_scanner_config_parent(target: Path, *, create: bool) -> tuple[int, str]:
    """Open ``.brigade`` by descriptors and return the ``scanners.toml`` leaf name."""
    target_root = target.expanduser().resolve()
    config_path = helpers._scanner_config_path(target_root)
    try:
        relative = config_path.relative_to(target_root)
    except ValueError as exc:
        raise OSError("scanner config escapes target") from exc
    if len(relative.parts) < 2:
        raise OSError("scanner config path is incomplete")
    parent = ledger_mod._open_directory_nofollow(target_root)
    try:
        for component in relative.parts[:-1]:
            try:
                child = ledger_mod._dirfd_open_dir(parent, component)
            except FileNotFoundError:
                if not create:
                    raise
                ledger_mod._dirfd_mkdir(parent, component)
                child = ledger_mod._dirfd_open_dir(parent, component)
            os.close(parent)
            parent = child
        return parent, relative.parts[-1]
    except BaseException:
        os.close(parent)
        raise


def _publish_scanner_config(target: Path, data: bytes, *, force: bool) -> None:
    """Atomically publish ``scanners.toml`` without following a planted symlink."""
    parent, name = _open_scanner_config_parent(target, create=True)
    temporary_name = f".{name}.{uuid4().hex}.tmp"
    descriptor = -1
    try:
        try:
            named = ledger_mod._dirfd_stat(parent, name)
        except FileNotFoundError:
            named = None
        if named is not None:
            if stat.S_ISLNK(named.st_mode):
                raise OSError("scanner config is a symlink")
            if not stat.S_ISREG(named.st_mode):
                raise OSError("scanner config is not a regular file")
            if not force:
                raise FileExistsError(name)
        descriptor = ledger_mod._dirfd_open_file(
            parent,
            temporary_name,
            # _dirfd_open_file is descriptor-relative on both platforms; Windows gets
            # its no-follow guarantee from the NT handle, so the POSIX bit stays optional.
            inbox_mod._INBOX_TEMP_MODE | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        with os.fdopen(os.dup(descriptor), "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.close(descriptor)
        descriptor = -1
        try:
            named = ledger_mod._dirfd_stat(parent, name)
        except FileNotFoundError:
            named = None
        if named is not None:
            if stat.S_ISLNK(named.st_mode):
                raise OSError("scanner config is a symlink")
            if not stat.S_ISREG(named.st_mode):
                raise OSError("scanner config is not a regular file")
            if not force:
                raise FileExistsError(name)
        ledger_mod._dirfd_replace(parent, temporary_name, name)
        temporary_name = ""
        ledger_mod._dirfd_fsync(parent)
    finally:
        if descriptor != -1:
            os.close(descriptor)
        if temporary_name:
            try:
                ledger_mod._dirfd_unlink(parent, temporary_name)
            except FileNotFoundError:
                pass
        os.close(parent)


def scanners_init(*, target: Path, force: bool = False, update_gitignore: bool = True) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    _require_scanner_descriptor_operations()
    path = helpers._scanner_config_path(target)
    try:
        _publish_scanner_config(target, config_mod._format_scanner_toml().encode("utf-8"), force=force)
    except FileExistsError:
        print(f"error: scanner config already exists: {path}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: scanner config refused: {exc}", file=sys.stderr)
        return 2
    try:
        execution_mod._bind_released_unbound_scanner_runs_root(target)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"scanner_config: {path}")
    print(f"scanners: {len(constants.SCANNER_DEFAULTS)}")
    if update_gitignore:
        result = apply_gitignore(target, helpers._work_selection(target, dogfood_cmd.default_handoff_inbox(target)))
        print(f"gitignore: {result}")
    else:
        print("gitignore: skipped")
    print("next_command: brigade work scanners plan")
    return 0


def scanners_list(*, target: Path, json_output: bool = False) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    scanners, errors = config_mod._load_scanner_config(target)
    payload = {
        "target": str(target),
        "config_path": str(helpers._scanner_config_path(target)),
        "valid": not errors,
        "errors": errors,
        "scanners": scanners,
    }
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if not errors else 1
    print(f"work scanners: {target}")
    print(f"config_path: {helpers._scanner_config_path(target)}")
    if errors:
        print(f"errors: {len(errors)}")
        for error in errors:
            print(f"- {error}")
        return 1
    if not scanners:
        print("scanners: none")
        return 0
    for scanner in scanners:
        status = "enabled" if scanner.get("enabled", True) else "disabled"
        print(f"- {scanner.get('id')} [{status}] {scanner.get('cadence')} source={scanner.get('source')}")
        print(f"  command: {scanner.get('command')}")
        print(f"  output: {scanner.get('output_path')}")
        if scanner.get("import_path"):
            print(f"  import: {scanner.get('import_path')} ({scanner.get('import_format', 'jsonl')})")
    return 0


def scanners_show(*, target: Path, scanner_id: str, json_output: bool = False) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    scanners, errors = config_mod._load_scanner_config(target)
    scanner = None
    for item in scanners:
        if item.get("id") == scanner_id:
            scanner = item
            break
    payload = {
        "target": str(target),
        "config_path": str(helpers._scanner_config_path(target)),
        "valid": not errors,
        "errors": errors,
        "scanner": scanner,
    }
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if scanner is not None and not errors else 1
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    if scanner is None:
        print(f"error: scanner not found: {scanner_id}", file=sys.stderr)
        return 1
    print(f"scanner: {scanner.get('id')}")
    print(f"enabled: {scanner.get('enabled')}")
    print(f"source: {scanner.get('source')}")
    print(f"cadence: {scanner.get('cadence')}")
    print(f"timeout: {scanner.get('timeout')}")
    print(f"output_path: {scanner.get('output_path')}")
    if scanner.get("import_path"):
        print(f"import_path: {scanner.get('import_path')}")
        print(f"import_format: {scanner.get('import_format', 'jsonl')}")
    print(f"conflict_window: {scanner.get('conflict_window')}")
    print(f"command: {scanner.get('command')}")
    return 0


def scanners_plan(*, target: Path, json_output: bool = False) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    payload = health_mod._scanner_plan_payload(target)
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if payload["valid"] else 1
    print(f"work scanners plan: {target}")
    print(f"config_path: {payload['config_path']}")
    if payload["errors"]:
        print(f"errors: {len(payload['errors'])}")
        for error in payload["errors"]:
            print(f"- {error}")
        return 1
    planned = payload.get("planned") if isinstance(payload.get("planned"), list) else []
    if not planned:
        print("planned: none")
    else:
        print("planned:")
        for item in planned:
            print(
                f"- {item.get('id')} {item.get('start')}-{item.get('end')} "
                f"{item.get('cadence')} output={item.get('output_path')}"
            )
    conflicts = payload.get("conflicts") if isinstance(payload.get("conflicts"), list) else []
    if conflicts:
        print("conflicts:")
        for item in conflicts:
            print(f"- {item.get('type')}: {', '.join(str(v) for v in item.get('scanners', []))}")
    else:
        print("conflicts: none")
    suggestions = payload.get("suggestions") if isinstance(payload.get("suggestions"), list) else []
    if suggestions:
        print("suggested_schedule:")
        for item in suggestions:
            print(f"- {item.get('id')}: {item.get('suggested_cadence')}")
    return 0


def scanners_doctor(*, target: Path, json_output: bool = False, import_issues: bool = False) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    _require_scanner_descriptor_operations()
    health = health_mod._scanner_health(target)
    imported: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    skipped_dismissed: list[dict[str, Any]] = []
    if import_issues:
        records = health_mod._scanner_health_issue_records(target)
        imported, skipped, skipped_dismissed, _rejected = ledger_mod._append_import_records(target, records)
        health["import_issues"] = {
            "created": len(imported),
            "skipped": len(skipped),
            "dismissed": len(skipped_dismissed),
            "imports": imported,
        }
    if json_output:
        print(json.dumps(health, indent=2, sort_keys=True))
        return 0 if not any(check.get("status") == constants.FAIL for check in health["checks"]) else 1
    print(f"work scanners doctor: {target}")
    print(f"config_path: {health['config_path']}")
    for check in health["checks"]:
        helpers._doctor_line(str(check.get("status")), str(check.get("name")), check.get("detail"))
    next_run = health.get("next_run")
    if isinstance(next_run, dict):
        print(f"next_scanner: {next_run.get('id')} {next_run.get('start')} {next_run.get('cadence')}")
    if import_issues:
        print(f"imported_issues: {len(imported)}")
        print(f"skipped_issues: {len(skipped)}")
        print(f"dismissed_issues: {len(skipped_dismissed)}")
    return 0 if not any(check.get("status") == constants.FAIL for check in health["checks"]) else 1


def _select_scanners_for_run(
    target: Path,
    *,
    scanner_id: str | None,
    all_matching: bool,
    due: bool,
    include_disabled: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    scanners, errors = config_mod._load_scanner_config(target)
    if errors:
        return [], [], errors
    if scanner_id:
        selected = [item for item in scanners if item.get("id") == scanner_id]
        if not selected:
            return [], [], [f"scanner not found: {scanner_id}"]
    elif all_matching or due:
        selected = list(scanners)
    else:
        return [], [], ["scanner id, --all, or --due is required"]
    runnable: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for scanner in selected:
        if not scanner.get("enabled", True) and not include_disabled:
            if scanner_id:
                return [], [], [f"scanner disabled: {scanner_id}"]
            skipped.append({"scanner": scanner, "reason": "disabled"})
            continue
        if due and not health_mod._scanner_is_due(target, scanner):
            skipped.append({"scanner": scanner, "reason": "not_due"})
            continue
        runnable.append(scanner)
    return runnable, skipped, []


def _scanners_run_payload(
    *,
    target: Path,
    scanner_id: str | None = None,
    all_matching: bool = False,
    due: bool = False,
    include_disabled: bool = False,
    force: bool = False,
    ingest_output: bool = False,
    require_selector: bool = True,
    isolated_scanners: bool = False,
) -> tuple[dict[str, Any], int]:
    target = target.expanduser().resolve()
    if not target.is_dir():
        return {
            "target": str(target),
            "errors": [f"--target is not a directory: {target}"],
            "runs": [],
            "skipped": [],
        }, 2
    _require_scanner_descriptor_operations()
    selector_count = sum(1 for item in (scanner_id, all_matching, due) if bool(item))
    if require_selector and selector_count != 1:
        error = "pass exactly one of scanner id, --all, or --due"
        return {"target": str(target), "errors": [error], "runs": [], "skipped": []}, 2
    if not require_selector and selector_count > 1:
        error = "pass only one of scanner id, --all, or --due"
        return {"target": str(target), "errors": [error], "runs": [], "skipped": []}, 2
    if not helpers._scanner_config_path(target).is_file():
        error = f"scanner config missing: {helpers._scanner_config_path(target)}"
        return {"target": str(target), "errors": [error], "runs": [], "skipped": []}, 2
    running = health_mod._scanner_running_receipts(target)
    if running and not force:
        error = f"scanner run already in progress: {running[0].get('run_id')}"
        return {"target": str(target), "errors": [error], "runs": [], "skipped": []}, 2
    selected, skipped, errors = _select_scanners_for_run(
        target,
        scanner_id=scanner_id,
        all_matching=all_matching,
        due=due,
        include_disabled=include_disabled,
    )
    if errors:
        return {"target": str(target), "errors": errors, "runs": [], "skipped": skipped}, 2
    before_counts = inbox_mod._scanner_import_counts(target)
    runs: list[dict[str, Any]] = []
    contexts: list[tuple[dict[str, Any], dict[str, Any]]] = []
    try:
        for scanner in selected:
            skipped_rows = [
                {"scanner_id": item["scanner"].get("id"), "reason": item["reason"]}
                for item in skipped
                if isinstance(item.get("scanner"), dict)
            ]
            with _scanner_inbox_run_lock(target):
                try:
                    snapshot = inbox_mod._snapshot_scanner_inbox(target)
                except OSError as exc:
                    # Never launch a scanner without a trustworthy pre-run inbox
                    # snapshot: rollback would otherwise publish an empty value
                    # over the real pre-run state.
                    return {
                        "target": str(target),
                        "errors": [f"scanner inbox snapshot failed before run: {exc}"],
                        "runs": runs,
                        "skipped": skipped_rows,
                    }, 2
                try:
                    inbox_mod._revalidate_scanner_inbox_snapshot(target, snapshot)
                except OSError as exc:
                    # The lock only excludes honest Brigade writers; a same-UID
                    # writer that replaced or modified the inbox in the gap is
                    # caught here, before it can be stamped as scanner-created.
                    return {
                        "target": str(target),
                        "errors": [f"scanner inbox changed before scanner launch: {exc}"],
                        "runs": runs,
                        "skipped": skipped_rows,
                    }, 2
                before_raw = snapshot.raw
                before_imports = [item for row in snapshot.rows if (item := inbox_mod._raw_row_object(row)) is not None]
                before_ids = {
                    str(item.get("id"))
                    for item in before_imports
                    if isinstance(item, dict) and isinstance(item.get("id"), str)
                }
                run = execution_mod._scanner_run_one(target, scanner, force=force, isolated=isolated_scanners)
                # Cover stamp/receipt failures: authority exists from `_scanner_run_one`.
                runs.append(run)
                if run.get("runs_directory_error"):
                    return {
                        "target": str(target),
                        "errors": [str(run.get("error") or "scanner runs directory is unavailable")],
                        "runs": runs,
                        "skipped": skipped_rows,
                    }, 1
                execution_mod._register_scanner_run_proof(scanner, run)
                try:
                    stamped_ids = imports_mod._scanner_stamp_new_imports(
                        target=target,
                        scanner=scanner,
                        run=run,
                        before_ids=before_ids,
                        before_imports=before_imports,
                        before_raw=before_raw,
                        before_snapshot=snapshot,
                    )
                except inbox_lock.InboxLockTimeout as exc:
                    # An escaped holder must fail this run with a recorded
                    # reason instead of hanging the launcher (and, behind its
                    # run lock, every outside writer).
                    run["status"] = "failed"
                    run["error"] = f"scanner stamping could not take the inbox writer lock: {exc}"
                    stamped_ids = []
                run["provenance_imports_stamped"] = len(stamped_ids)
                if stamped_ids:
                    run["stamped_import_ids"] = stamped_ids
                execution_mod._write_scanner_run_receipt(run)
                contexts.append((scanner, run))
        ingest_errors: list[str] = []
        ingest_payloads: list[tuple[dict[str, Any], dict[str, Any], Path, list[dict[str, Any]]]] = []
        if ingest_output:
            for scanner, run in contexts:
                if run.get("status") != "completed":
                    continue
                path, records, errors = imports_mod._scanner_validate_import_output(target, scanner)
                if errors:
                    ingest_errors.extend(errors)
                    continue
                if path is not None:
                    ingest_payloads.append(
                        (
                            scanner,
                            run,
                            path,
                            imports_mod._scanner_enrich_import_records(
                                target=target, scanner=scanner, run=run, records=records
                            ),
                        )
                    )
            if ingest_errors:
                after_counts = inbox_mod._scanner_import_counts(target)
                payload = {
                    "target": str(target),
                    "runs_root": str(helpers._scanner_runs_root(target)),
                    "selected": len(selected),
                    "completed": len([run for run in runs if run.get("status") == "completed"]),
                    "failed": len([run for run in runs if run.get("status") != "completed"]),
                    "skipped": [
                        {"scanner_id": item["scanner"].get("id"), "reason": item["reason"]}
                        for item in skipped
                        if isinstance(item.get("scanner"), dict)
                    ],
                    "imports_before": before_counts,
                    "imports_after": after_counts,
                    "ingest_output": True,
                    "ingest_errors": ingest_errors,
                    "runs": runs,
                }
                return payload, 2
            for scanner, run, path, records in ingest_payloads:
                scanner_source = str(scanner.get("source") or "scanner").strip() or "scanner"
                try:
                    with _scanner_inbox_writer_lock(target):
                        # The dedup input and rollback snapshot are canonical
                        # state: capture them under the writer lock so a
                        # concurrent commit can neither be duplicated by the
                        # append nor deleted by a later stale-snapshot rollback.
                        try:
                            existing_imports = inbox_mod._scanner_inbox_imports(target)
                            inbox_snapshot = inbox_mod._scanner_inbox_bytes(target)
                        except OSError:
                            run["ingest_output"] = {
                                "path": str(path),
                                "created": 0,
                                "skipped": 0,
                                "dismissed": 0,
                                "rejected": len(records),
                                "rejection_reasons": {"inbox_persistence_failed": len(records)},
                                "records": len(records),
                                "created_import_ids": [],
                                "skipped_source_fingerprints": [],
                                "dismissed_source_fingerprints": [],
                            }
                            execution_mod._write_scanner_run_receipt(run)
                            continue
                        inbox_exists = True
                        try:
                            existing_inbox = inbox_mod._open_scanner_inbox(target, os.O_RDONLY)
                        except OSError:
                            inbox_exists = False
                        else:
                            os.close(existing_inbox)
                        before_files = ledger_mod._snapshot_external_file_authorities(target)
                        imported, skipped_records, skipped_dismissed, rejected = ledger_mod._append_import_records(
                            target,
                            records,
                            provenance_source=scanner_source,
                            contain_provenance_errors=True,
                            migrate_untrusted_identities=True,
                            preserve_existing_raw=lambda data: inbox_mod._append_scanner_inbox_bytes(target, data),
                            restore_existing_raw=lambda data, exists: inbox_mod._restore_scanner_inbox_bytes(
                                target, data, exists
                            ),
                            existing_imports=existing_imports,
                        )
                        if imported:
                            execution_mod._SCANNER_RUN_PUBLICATION_SNAPSHOTS[id(run)] = {
                                "target": target,
                                "inbox": inbox_snapshot,
                                "inbox_exists": inbox_exists,
                                "proof_items": list(imported),
                                "files": before_files,
                            }
                        if execution_mod._scanner_run_proof(scanner, run) is not None:
                            for item in imported:
                                execution_mod._record_scanner_import_proof(scanner, run, item)
                        run["ingest_output"] = {
                            "path": str(path),
                            "created": len(imported),
                            "skipped": len(skipped_records),
                            "dismissed": len(skipped_dismissed),
                            "rejected": len(rejected),
                            "rejection_reasons": {rejected[0]: len(rejected)} if rejected else {},
                            "records": len(records),
                            "created_import_ids": [
                                str(item.get("id")) for item in imported if isinstance(item.get("id"), str)
                            ],
                            "skipped_source_fingerprints": [
                                fingerprint
                                for record in skipped_records
                                if (fingerprint := ledger_mod._import_fingerprint(record))
                            ],
                            "dismissed_source_fingerprints": [
                                fingerprint
                                for record in skipped_dismissed
                                if (fingerprint := ledger_mod._import_fingerprint(record))
                            ],
                        }
                        # Publish the run receipt while the writer lock is
                        # still held: its failure path rolls the inbox back to
                        # the pre-append snapshot, so a trusted commit must not
                        # be able to land between snapshot and rollback.
                        execution_mod._write_scanner_run_receipt(run)
                except inbox_lock.InboxLockTimeout as exc:
                    # An escaped holder must fail this run with a recorded
                    # reason instead of hanging the launcher (and, behind its
                    # run lock, every outside writer).
                    run["status"] = "failed"
                    run["ingest_output"] = {
                        "path": str(path),
                        "created": 0,
                        "skipped": 0,
                        "dismissed": 0,
                        "rejected": len(records),
                        "rejection_reasons": {"inbox_lock_busy": len(records)},
                        "records": len(records),
                        "created_import_ids": [],
                        "skipped_source_fingerprints": [],
                        "dismissed_source_fingerprints": [],
                    }
                    run["error"] = f"output ingestion could not take the inbox writer lock: {exc}"
                    execution_mod._write_scanner_run_receipt(run)
                    continue
        after_counts = inbox_mod._scanner_import_counts(target)
        payload = {
            "target": str(target),
            "runs_root": str(helpers._scanner_runs_root(target)),
            "selected": len(selected),
            "completed": len([run for run in runs if run.get("status") == "completed"]),
            "failed": len([run for run in runs if run.get("status") != "completed"]),
            "skipped": [
                {"scanner_id": item["scanner"].get("id"), "reason": item["reason"]}
                for item in skipped
                if isinstance(item.get("scanner"), dict)
            ],
            "imports_before": before_counts,
            "imports_after": after_counts,
            "ingest_output": ingest_output,
            "ingest_errors": ingest_errors,
            "runs": runs,
        }
        return payload, 0 if payload["failed"] == 0 else 1
    finally:
        for run in runs:
            execution_mod._release_scanner_run_directory_authority(run)


def scanners_run(
    *,
    target: Path,
    scanner_id: str | None = None,
    all_matching: bool = False,
    due: bool = False,
    include_disabled: bool = False,
    force: bool = False,
    ingest_output: bool = False,
    json_output: bool = False,
    isolated_scanners: bool = False,
) -> int:
    payload, rc = _scanners_run_payload(
        target=target,
        scanner_id=scanner_id,
        all_matching=all_matching,
        due=due,
        include_disabled=include_disabled,
        force=force,
        ingest_output=ingest_output,
        isolated_scanners=isolated_scanners,
    )
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return rc
    errors = payload.get("errors") if isinstance(payload.get("errors"), list) else []
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return rc
    print(f"work scanners run: {payload.get('target')}")
    print(f"runs_root: {payload['runs_root']}")
    print(f"selected: {payload['selected']}")
    print(f"completed: {payload['completed']}")
    print(f"failed: {payload['failed']}")
    for item in payload["skipped"]:
        print(f"skipped: {item['scanner_id']} {item['reason']}")
    runs_value = payload.get("runs")
    runs = runs_value if isinstance(runs_value, list) else []
    for run in runs:
        print(
            f"- {run.get('run_id')} {run.get('scanner_id')} "
            f"[{run.get('status')}] exit={run.get('exit_code')} timed_out={run.get('timed_out')}"
        )
        if run.get("error"):
            print(f"  error: {run.get('error')}")
        if run.get("ingest_output"):
            ingest = run["ingest_output"]
            print(
                "  ingest_output: "
                f"created={ingest.get('created')} skipped={ingest.get('skipped')} dismissed={ingest.get('dismissed')}"
            )
        if run.get("provenance_imports_stamped"):
            print(f"  provenance_imports_stamped: {run.get('provenance_imports_stamped')}")
        print(f"  logs: {run.get('stdout_path')} {run.get('stderr_path')}")
    before_value = payload.get("imports_before")
    before_counts = before_value if isinstance(before_value, dict) else {}
    after_value = payload.get("imports_after")
    after_counts = after_value if isinstance(after_value, dict) else {}
    print(f"pending_imports_before: {before_counts.get('total', 0)}")
    print(f"pending_imports_after: {after_counts.get('total', 0)}")
    return rc


def scanners_runs(*, target: Path, json_output: bool = False, limit: int = 20) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    _require_scanner_descriptor_operations()
    receipts = health_mod._scanner_receipts(target)[:limit]
    payload = {"target": str(target), "runs_root": str(helpers._scanner_runs_root(target)), "runs": receipts}
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    print(f"work scanner runs: {target}")
    print(f"runs_root: {payload['runs_root']}")
    if not receipts:
        print("runs: none")
        return 0
    for receipt in receipts:
        print(
            f"- {receipt.get('run_id')} {receipt.get('scanner_id')} "
            f"[{receipt.get('status')}] exit={receipt.get('exit_code')} {receipt.get('started_at')}"
        )
    return 0


def scanners_run_show(*, target: Path, run_id: str, json_output: bool = False) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    _require_scanner_descriptor_operations()
    matches = [
        receipt
        for receipt in health_mod._scanner_receipts(target)
        if str(receipt.get("run_id") or "").startswith(run_id)
    ]
    if not matches:
        print(f"error: scanner run not found: {run_id}", file=sys.stderr)
        return 1
    if len(matches) > 1:
        print(f"error: scanner run id is ambiguous: {run_id}", file=sys.stderr)
        return 2
    receipt = matches[0]
    if json_output:
        print(json.dumps({"target": str(target), "run": receipt}, indent=2, sort_keys=True))
        return 0
    print(f"scanner_run: {receipt.get('run_id')}")
    print(f"scanner: {receipt.get('scanner_id')}")
    print(f"source: {receipt.get('source')}")
    print(f"status: {receipt.get('status')}")
    print(f"started_at: {receipt.get('started_at')}")
    if receipt.get("completed_at"):
        print(f"completed_at: {receipt.get('completed_at')}")
    print(f"duration_seconds: {receipt.get('duration_seconds')}")
    print(f"exit_code: {receipt.get('exit_code')}")
    print(f"timed_out: {receipt.get('timed_out')}")
    print(f"stdout: {receipt.get('stdout_path')}")
    print(f"stderr: {receipt.get('stderr_path')}")
    if receipt.get("stdout_summary"):
        print(f"stdout_summary: {helpers._terminal_safe_short(str(receipt.get('stdout_summary')))}")
    if receipt.get("stderr_summary"):
        print(f"stderr_summary: {helpers._terminal_safe_short(str(receipt.get('stderr_summary')))}")
    return 0
