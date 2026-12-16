"""Scanner import provenance, lifecycle reconciliation, stamping, and import-output validation."""

from __future__ import annotations

import json
import os
import stat

from collections import Counter
from pathlib import Path
from typing import Any
from uuid import uuid4

from .. import dirfd as dirfd_mod
from . import ledger as ledger_mod, config as config_mod, scanner_errors
from .inbox_lock import inbox_writer_lock as _scanner_inbox_writer_lock
from .scanner_platform import (
    require_scanner_descriptor_operations as _require_scanner_descriptor_operations,
    scanner_import_read_primitives_available as _scanner_import_read_primitives_available,
)
from . import scanner_execution as execution_mod
from . import scanner_inbox as inbox_mod


def _scanner_import_fingerprint(record: dict[str, Any], *, scanner: dict[str, Any]) -> str:
    metadata_value = record.get("metadata")
    metadata = metadata_value if isinstance(metadata_value, dict) else {}
    scanner_source = str(scanner.get("source") or "scanner").strip() or "scanner"
    source_key = ledger_mod._safe_self_import_source_item_key(
        metadata.get("source_item_key"), importer_source=scanner_source
    )
    source_fingerprint = ledger_mod._safe_stable_source_fingerprint(metadata.get("source_fingerprint"))
    if (
        source_key is not None
        and source_fingerprint is not None
        and not ledger_mod._has_canonical_untrusted_import_identity(record)
    ):
        return source_fingerprint
    return ledger_mod._untrusted_import_canonical_hash(record)


def _scanner_import_provenance(
    *,
    target: Path,
    scanner: dict[str, Any],
    run: dict[str, Any],
    record: dict[str, Any],
) -> dict[str, Any]:
    metadata_value = record.get("metadata")
    metadata = metadata_value if isinstance(metadata_value, dict) else {}
    output_after = run.get("output_after") if isinstance(run.get("output_after"), dict) else None
    provenance = {
        "scanner_id": scanner.get("id"),
        "scanner_source": scanner.get("source"),
        "scanner_run_id": run.get("run_id"),
        "scanner_receipt_path": execution_mod._scanner_run_receipt_path(run),
        "scanner_output_path_snapshot": output_after,
        "source_fingerprint": _scanner_import_fingerprint(record, scanner=scanner),
    }
    import_path = config_mod._scanner_import_path(target, scanner)
    if import_path is not None:
        provenance["scanner_import_path"] = str(import_path)
    return {key: value for key, value in {**metadata, **provenance}.items() if value is not None}


def _scanner_enrich_import_records(
    *,
    target: Path,
    scanner: dict[str, Any],
    run: dict[str, Any],
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for record in records:
        scanner_source = str(scanner.get("source") or "scanner").strip() or "scanner"
        item = ledger_mod._sanitize_untrusted_import_record(record, importer_source=scanner_source)
        item["metadata"] = _scanner_import_provenance(target=target, scanner=scanner, run=run, record=item)
        enriched.append(item)
    return enriched


_LIFECYCLE_FIELD_KEYS = frozenset({"status", "updated_at", "dismissed_at", "dismiss_reason"})

_SCANNER_LIFECYCLE_TRANSITIONS: dict[tuple[str, str], frozenset[str]] = {
    ("pending", "dismissed"): frozenset({"status", "updated_at", "dismissed_at", "dismiss_reason"}),
}


def _scanner_row_status(item: dict[str, Any]) -> str:
    status = item.get("status", "pending")
    return status if isinstance(status, str) and status.strip() else "pending"


def _reconcile_known_row(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    scanner: dict[str, Any],
    run_proof: execution_mod._ScannerRunProof | None,
) -> dict[str, Any] | None:
    """Return a narrow lifecycle rewrite, or None when the action is unauthorized.

    A replacement row is accepted only as a legal producer action: a trusted
    built-in scanner, the exact verifier-held run proof, ``before.source ==
    scanner.source``, an allowed state transition, and unchanged non-lifecycle
    fields. The returned row is ``before`` plus the transition's allowed fields
    from ``after``.
    """
    if run_proof is None or before.get("id") != after.get("id"):
        return None
    if not execution_mod._trusted_builtin_scanner(scanner):
        return None
    if before.get("source") != scanner.get("source"):
        return None
    before_status = _scanner_row_status(before)
    after_status = _scanner_row_status(after)
    allowed_fields = _SCANNER_LIFECYCLE_TRANSITIONS.get((before_status, after_status))
    if allowed_fields is None:
        return None
    before_body = {key: value for key, value in before.items() if key not in _LIFECYCLE_FIELD_KEYS}
    after_body = {key: value for key, value in after.items() if key not in _LIFECYCLE_FIELD_KEYS}
    if before_body != after_body:
        return None
    applied = dict(before)
    for key in allowed_fields:
        if key in after:
            applied[key] = after[key]
    if after_status == "dismissed":
        dismissed_at = applied.get("dismissed_at")
        if not isinstance(dismissed_at, str) or not dismissed_at.strip():
            return None
    return applied


def _scanner_stamp_new_imports(
    *,
    target: Path,
    scanner: dict[str, Any],
    run: dict[str, Any],
    before_ids: set[str],
    before_imports: list[dict[str, Any]],
    before_raw: bytes | None = None,
    before_snapshot: inbox_mod._ScannerInboxSnapshot | None = None,
) -> list[str]:
    """Stamp self-imports as one locked canonical transaction.

    The writer lock spans the live inbox read through publication and
    rollback-state capture: a concurrent marked child cannot commit into the
    gap between the launcher's snapshot and its publication, so its row is
    never overwritten and rollback never restores a stale pre-read state.
    Nested acquisitions are reentrant per process.
    """
    with _scanner_inbox_writer_lock(target):
        return _scanner_stamp_new_imports_locked(
            target=target,
            scanner=scanner,
            run=run,
            before_ids=before_ids,
            before_imports=before_imports,
            before_raw=before_raw,
            before_snapshot=before_snapshot,
        )


def _scanner_stamp_new_imports_locked(
    *,
    target: Path,
    scanner: dict[str, Any],
    run: dict[str, Any],
    before_ids: set[str],
    before_imports: list[dict[str, Any]],
    before_raw: bytes | None = None,
    before_snapshot: inbox_mod._ScannerInboxSnapshot | None = None,
) -> list[str]:
    if before_snapshot is not None:
        before_raw = before_snapshot.raw
    if before_raw is None:
        before_raw = b""
    try:
        imports_raw = inbox_mod._scanner_inbox_bytes(target)
    except OSError:
        run["self_import"] = {
            "created": 0,
            "rejected": 1,
            "rejection_reasons": {"provenance_stamp_failed": 1},
        }
        return []
    stamped_ids: list[str] = []
    staged_proof_items: list[dict[str, Any]] = []
    rejected = 0
    scanner_source = str(scanner.get("source") or "scanner").strip() or "scanner"
    trusted_scanner = execution_mod._trusted_builtin_scanner(scanner)
    run_proof = execution_mod._scanner_run_proof(scanner, run)
    existing_identities = {
        (identity, ledger_mod._import_fingerprint(item), content_identity)
        for item in before_imports
        if (
            isinstance(item, dict)
            and (
                ledger_mod._has_locally_stamped_import_proof(item, target=target)
                or ledger_mod._has_persisted_import_proof(item, target=target)
            )
            and (identity := ledger_mod._import_source_identity(item)) is not None
            and (content_identity := ledger_mod._import_content_identity(item)) is not None
        )
    }
    before_rows = inbox_mod._raw_jsonl_rows(before_raw)
    after_rows = inbox_mod._raw_jsonl_rows(imports_raw)
    remaining_before = Counter(before_rows)
    exit_code = run.get("exit_code")
    run_failed = (
        run.get("status") == "failed"
        or bool(run.get("timed_out"))
        or (isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0)
    )
    if run_failed:
        # A failed run carries no proof: restore the pre-run inbox so rows the
        # scanner appended can never become eligible work.
        unmatched = 0
        for raw in after_rows:
            if remaining_before[raw]:
                remaining_before[raw] -= 1
            else:
                unmatched += 1
        try:
            inbox_mod._restore_scanner_inbox_snapshot_direct(
                target,
                before_snapshot if before_snapshot is not None else before_raw,
            )
        except OSError:
            run["self_import"] = {
                "created": 0,
                "rejected": unmatched + 1,
                "rejection_reasons": {"provenance_stamp_failed": unmatched + 1},
            }
            return []
        run["self_import"] = {
            "created": 0,
            "rejected": unmatched,
            "rejection_reasons": {"run_not_completed": unmatched},
        }
        return []
    before_by_id: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for index, raw in enumerate(before_rows):
        item = inbox_mod._raw_row_object(raw)
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            before_by_id.setdefault(item["id"], []).append((index, item))
    replacements: dict[int, bytes] = {}
    new_rows: list[bytes] = []
    for raw in after_rows:
        if remaining_before[raw]:
            remaining_before[raw] -= 1
            continue
        item = inbox_mod._raw_row_object(raw)
        if item is not None and isinstance(item.get("id"), str):
            candidates = before_by_id.get(item["id"], [])
            matching_index = None
            applied: dict[str, Any] | None = None
            for index, before_item in candidates:
                if index in replacements:
                    continue
                applied = _reconcile_known_row(
                    before_item,
                    item,
                    scanner=scanner,
                    run_proof=run_proof,
                )
                if applied is not None:
                    matching_index = index
                    break
            if candidates:
                if matching_index is not None and applied is not None:
                    replacements[matching_index] = json.dumps(applied, sort_keys=True).encode("utf-8") + b"\n"
                else:
                    rejected += 1
                continue
        new_rows.append(raw)

    final_rows: list[bytes] = []
    for index, raw in enumerate(before_rows):
        final_rows.append(replacements.get(index, raw))
    for raw in new_rows:
        item = inbox_mod._raw_row_object(raw)
        if item is None:
            rejected += 1
            continue
        producer_proof = ledger_mod._has_persisted_import_proof(item, target=target)
        item_proof = (
            ledger_mod._make_locally_stamped_import_proof(item, importer_source=scanner_source)
            if producer_proof and run_proof is not None
            else None
        )
        locally_stamped = ledger_mod._is_locally_stamped_self_import(
            item, importer_source=scanner_source, proof=item_proof
        )
        trusted_local = locally_stamped and trusted_scanner and run_proof is not None
        raw_record, errors = ledger_mod._validate_import_record(
            item,
            label="self-import",
            allow_non_task_fields=trusted_local,
        )
        if errors or raw_record is None:
            rejected += 1
            continue
        record_proof = (
            ledger_mod._make_locally_stamped_import_proof(raw_record, importer_source=scanner_source)
            if trusted_local
            else None
        )
        sanitized = ledger_mod._sanitize_self_import_record(
            raw_record,
            importer_source=scanner_source,
            target=target,
            trusted_producer=trusted_local,
            proof=record_proof,
        )
        identity = ledger_mod._import_source_identity(sanitized)
        content_identity = ledger_mod._import_content_identity(sanitized)
        if (identity, ledger_mod._import_fingerprint(sanitized), content_identity) in existing_identities:
            rejected += 1
            continue
        metadata = _scanner_import_provenance(target=target, scanner=scanner, run=run, record=sanitized)
        try:
            rebuilt = ledger_mod._make_import(
                str(sanitized["text"]),
                kind=str(sanitized["kind"]),
                source=scanner_source,
                metadata=metadata,
                task_type=sanitized.get("type") if isinstance(sanitized.get("type"), str) else None,
                priority=sanitized.get("priority") if isinstance(sanitized.get("priority"), str) else None,
                acceptance=sanitized.get("acceptance") if isinstance(sanitized.get("acceptance"), list) else None,
                template=sanitized.get("template") if isinstance(sanitized.get("template"), str) else None,
                provenance_source=scanner_source,
            )
        except ledger_mod._ImportProvenanceError:
            rejected += 1
            continue
        if final_rows and not final_rows[-1].endswith((b"\n", b"\r")):
            final_rows.append(b"\n")
        final_rows.append(json.dumps(rebuilt, sort_keys=True).encode("utf-8") + b"\n")
        rebuilt_identity = ledger_mod._import_source_identity(rebuilt)
        rebuilt_content_identity = ledger_mod._import_content_identity(rebuilt)
        if rebuilt_identity is not None and rebuilt_content_identity is not None:
            existing_identities.add(
                (rebuilt_identity, ledger_mod._import_fingerprint(rebuilt), rebuilt_content_identity)
            )
        stamped_ids.append(str(rebuilt["id"]))
        staged_proof_items.append(rebuilt)
    rendered = b"".join(final_rows)
    if rendered != imports_raw:
        before_files = ledger_mod._snapshot_external_file_authorities(target)
        inbox_exists = True
        try:
            existing_inbox = inbox_mod._open_scanner_inbox(target, os.O_RDONLY)
        except OSError:
            inbox_exists = False
        else:
            os.close(existing_inbox)
        try:
            inbox_mod._write_scanner_inbox_bytes(target, rendered)
        except OSError:
            run["self_import"] = {
                "created": 0,
                "rejected": rejected + len(stamped_ids) + 1,
                "rejection_reasons": {"provenance_stamp_failed": rejected + len(stamped_ids) + 1},
            }
            return []
        try:
            ledger_mod._write_persisted_import_proofs(target, staged_proof_items, operation_id=uuid4().hex)
        except BaseException:
            ledger_mod._remove_persisted_import_proofs(target, staged_proof_items)
            try:
                inbox_mod._write_scanner_inbox_bytes(target, imports_raw)
            except BaseException:
                inbox_mod._restore_scanner_inbox_snapshot_direct(target, imports_raw, exists=True)
                raise
            try:
                ledger_mod._restore_external_file_authorities(
                    target,
                    before_files,
                    owned=ledger_mod._persisted_import_proof_scopes(staged_proof_items),
                )
            except OSError as exc:
                raise OSError("scanner import binding rollback could not restore its retained snapshot") from exc
            run["self_import"] = {
                "created": 0,
                "rejected": rejected + len(stamped_ids) + 1,
                "rejection_reasons": {"provenance_stamp_failed": rejected + len(stamped_ids) + 1},
            }
            return []
        execution_mod._SCANNER_RUN_PUBLICATION_SNAPSHOTS[id(run)] = {
            "target": target,
            "inbox": imports_raw,
            "inbox_exists": inbox_exists,
            "proof_items": list(staged_proof_items),
            "files": before_files,
        }
        if run_proof is not None:
            for rebuilt in staged_proof_items:
                execution_mod._record_scanner_import_proof(scanner, run, rebuilt)
    if stamped_ids or rejected:
        run["self_import"] = {
            "created": len(stamped_ids),
            "rejected": rejected,
            "rejection_reasons": {"provenance_stamp_failed": rejected} if rejected else {},
        }
    return stamped_ids


def _scanner_validate_import_output(
    target: Path,
    scanner: dict[str, Any],
) -> tuple[Path | None, list[dict[str, Any]], list[str]]:
    import_path = config_mod._scanner_import_path(target, scanner)
    if import_path is None:
        # No import_path means a self-importing scanner: its command appends to
        # the inbox directly (e.g. `brigade work import memory-refresh`,
        # `brigade handoff sync-issues`), so there is no JSONL file for the sweep
        # to ingest. Skip it silently rather than failing the whole sweep.
        return None, [], []
    if scanner.get("import_format", "jsonl") != "jsonl":
        return import_path, [], [f"{scanner.get('id')}: import_format must be jsonl"]
    try:
        records, errors = _scanner_read_import_jsonl(target, scanner)
    except (OSError, UnicodeDecodeError) as exc:
        return import_path, [], [scanner_errors.import_read_error(scanner.get("id"), import_path, exc)]
    return import_path, records, [f"{scanner.get('id')}: {error}" for error in errors]


def _scanner_import_identity(metadata: os.stat_result) -> tuple[int, ...]:
    # Directories leave out st_nlink: creating or removing any subdirectory changes it, so a sibling mkdir
    # in a shared ancestor looked like a swapped component (#2417). Device and inode still catch a swap.
    if stat.S_ISDIR(metadata.st_mode):
        return metadata.st_dev, metadata.st_ino, metadata.st_mode
    return metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink


def _validate_scanner_import_leaf(parent: int, name: str, descriptor: int) -> None:
    opened = os.fstat(descriptor)
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (
        not stat.S_ISREG(opened.st_mode)
        or opened.st_nlink != 1
        or not stat.S_ISREG(named.st_mode)
        or named.st_nlink != 1
        or _scanner_import_identity(opened) != _scanner_import_identity(named)
    ):
        raise OSError("scanner import file no longer matches its held descriptor")


def _validate_scanner_import_directories(anchor: int, directories: list[tuple[int, str]]) -> None:
    parent = anchor
    for descriptor, name in directories:
        opened = os.fstat(descriptor)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(named.st_mode)
            or _scanner_import_identity(opened) != _scanner_import_identity(named)
        ):
            raise OSError("scanner import parent no longer matches its held descriptor")
        parent = descriptor


def _scanner_import_relative_path(scanner: dict[str, Any]) -> Path:
    value = scanner.get("import_path")
    if not isinstance(value, str) or not value.strip():
        raise OSError("scanner import path is missing")
    path = Path(value)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise OSError("scanner import path must be relative and must not contain '..'")
    return path


def _open_scanner_import_directory(parent: int, name: str, flags: int) -> int:
    intended = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISDIR(intended.st_mode):
        raise OSError("scanner import directory is not a directory")
    descriptor = os.open(name, flags, dir_fd=parent)
    try:
        opened = os.fstat(descriptor)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or _scanner_import_identity(intended) != _scanner_import_identity(opened)
            or _scanner_import_identity(intended) != _scanner_import_identity(named)
        ):
            raise OSError("scanner import directory no longer matches its held descriptor")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _scanner_read_import_jsonl(target: Path, scanner: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Read scanner JSONL through descriptors rooted at the exact workspace target."""
    _require_scanner_descriptor_operations()
    if not _scanner_import_read_primitives_available():
        raise OSError("descriptor-relative scanner import operations are unavailable")
    relative = _scanner_import_relative_path(scanner)
    directory_flags = dirfd_mod.directory_flags()
    file_flags = dirfd_mod.file_flags(inbox_mod._INBOX_READ_MODE)
    absolute_target = Path(os.path.abspath(target.expanduser()))
    target_components = absolute_target.parts[1:]
    if not target_components:
        raise OSError("scanner import target must have a bindable parent")
    anchor = -1
    descriptor = -1
    directories: list[tuple[int, str]] = []
    try:
        anchor = os.open(absolute_target.anchor, directory_flags)
        parent = anchor
        for component in target_components:
            child = _open_scanner_import_directory(parent, component, directory_flags)
            directories.append((child, component))
            _validate_scanner_import_directories(anchor, directories)
            parent = child
        for component in relative.parts[:-1]:
            child = _open_scanner_import_directory(parent, component, directory_flags)
            directories.append((child, component))
            _validate_scanner_import_directories(anchor, directories)
            parent = child
        descriptor = os.open(relative.parts[-1], file_flags, dir_fd=parent)
        _validate_scanner_import_leaf(parent, relative.parts[-1], descriptor)
        _validate_scanner_import_directories(anchor, directories)
        before = os.fstat(descriptor)
        raw_chunks: list[bytes] = []
        raw_total = 0
        while chunk := os.read(descriptor, 1024 * 1024):
            raw_total += len(chunk)
            if raw_total > inbox_mod._SCANNER_INPUT_TOTAL_LIMIT_BYTES:
                raise inbox_mod.ScannerInputLimitExceeded(
                    f"scanner import file exceeds {inbox_mod._SCANNER_INPUT_TOTAL_LIMIT_BYTES} byte read limit"
                )
            raw_chunks.append(chunk)
        after = os.fstat(descriptor)
        _validate_scanner_import_leaf(parent, relative.parts[-1], descriptor)
        _validate_scanner_import_directories(anchor, directories)
        if _scanner_import_identity(before) != _scanner_import_identity(after):
            raise OSError("scanner import file changed while reading")
        raw_joined = b"".join(raw_chunks)
        inbox_mod._bounded_jsonl_rows(raw_joined)
        return ledger_mod._parse_import_jsonl(raw_joined.decode())
    finally:
        if descriptor != -1:
            os.close(descriptor)
        for child, _name in reversed(directories):
            os.close(child)
        if anchor != -1:
            os.close(anchor)
