"""Scanner inbox descriptor authority, locking, bounded snapshots, rollback, and JSONL helpers."""

from __future__ import annotations

import errno
import json
import os
import stat

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from .. import proc as proc_mod, dirfd as dirfd_mod
from . import helpers, inbox_lock, ledger as ledger_mod
from .inbox_lock import (
    inbox_writer_lock as _scanner_inbox_writer_lock,
    scanner_inbox_run_lock as _scanner_inbox_run_lock,
    verify_inbox_lock as _verify_scanner_inbox_run_lock,
    verify_inbox_writer_lock as _verify_scanner_inbox_writer_lock,
)
from .scanner_platform import (
    require_scanner_descriptor_operations as _require_scanner_descriptor_operations,
    scanner_inbox_has_single_link as _scanner_inbox_has_single_link,
    scanner_inbox_open_primitives_available as _scanner_inbox_open_primitives_available,
)

# Historical name kept for the writer-exclusion surface's existing callers/tests.
_scanner_inbox_lock_path = inbox_lock.inbox_lock_path


class ScannerInputLimitExceeded(OSError):
    """Typed failure when scanner input exceeds a configured byte limit."""


@dataclass(frozen=True)
class _ScannerInboxSnapshot:
    """One bounded single-read capture of the pre-run inbox state.

    Carries raw bytes, parsed rows, an existence flag, and the identity of the
    snapshotted inode so rollback can refuse a namespace swap. ``size`` and
    ``mtime_ns`` extend that refusal to same-inode concurrent writes.
    """

    raw: bytes
    rows: list[bytes]
    exists: bool
    identity: tuple[int, int] | None
    size: int | None = None
    mtime_ns: int | None = None


# Total byte budget for one inbox or scanner JSONL read, and for any single
# record inside it, so parsing never scales past what the verifier retains.
_SCANNER_INPUT_TOTAL_LIMIT_BYTES = proc_mod.MAX_CAPTURE_BYTES * 4

_SCANNER_RECORD_LIMIT_BYTES = 256 * 1024

_INBOX_READ_MODE = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)

_INBOX_TEMP_MODE = os.O_WRONLY | os.O_CREAT | os.O_EXCL


def _raw_jsonl_rows(raw: bytes) -> list[bytes]:
    return raw.splitlines(keepends=True)


def _raw_row_object(raw: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _scanner_inbox_path(target: Path) -> Path:
    """Return the inbox only when its parent remains contained by the target."""
    target_root = target.expanduser().resolve()
    inbox_path = helpers._imports_path(target_root)
    resolved_parent = inbox_path.parent.resolve(strict=False)
    try:
        resolved_parent.relative_to(target_root)
    except ValueError as exc:
        raise OSError("scanner inbox parent escapes target") from exc
    return resolved_parent / inbox_path.name


def _scanner_inbox_identity(metadata: os.stat_result) -> tuple[int, int] | None:
    """Return a meaningful device/inode identity when the platform supplies one."""
    try:
        device, inode = metadata.st_dev, metadata.st_ino
    except AttributeError:
        return None
    if not isinstance(device, int) or not isinstance(inode, int) or device <= 0 or inode <= 0:
        return None
    return device, inode


def _open_scanner_inbox_parent(target: Path, *, create: bool) -> tuple[int, str, tuple[tuple[int, int], ...]]:
    """Open the inbox parent by descriptors, rejecting every symlinked component."""
    if not _scanner_inbox_open_primitives_available():
        _require_scanner_descriptor_operations()
        raise OSError("descriptor-relative scanner inbox operations are unavailable")
    target_root = target.expanduser().resolve()
    inbox_path = helpers._imports_path(target_root)
    try:
        relative = inbox_path.relative_to(target_root)
    except ValueError as exc:
        raise OSError("scanner inbox escapes target") from exc
    if len(relative.parts) < 2:
        raise OSError("scanner inbox path is incomplete")
    directory_flags = dirfd_mod.directory_flags()
    descriptor = os.open(target_root, directory_flags)
    identities: list[tuple[int, int]] = []
    try:
        opened = os.fstat(descriptor)
        identity = _scanner_inbox_identity(opened)
        if not stat.S_ISDIR(opened.st_mode) or identity is None:
            raise OSError("scanner inbox root identity unavailable")
        identities.append(identity)
        for component in relative.parts[:-1]:
            try:
                child = os.open(component, directory_flags, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, 0o700, dir_fd=descriptor)
                child = os.open(component, directory_flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            opened = os.fstat(descriptor)
            identity = _scanner_inbox_identity(opened)
            if not stat.S_ISDIR(opened.st_mode) or identity is None:
                raise OSError("scanner inbox parent is not an identified directory")
            identities.append(identity)
        return descriptor, relative.parts[-1], tuple(identities)
    except BaseException:
        os.close(descriptor)
        raise


def _scanner_inbox_parent_is_current(target: Path, identities: tuple[tuple[int, int], ...]) -> bool:
    """Reject a namespace swap even though held descriptors would remain safe."""
    try:
        descriptor, _name, current = _open_scanner_inbox_parent(target, create=False)
    except OSError:
        return False
    try:
        return current == identities
    finally:
        os.close(descriptor)


def _validate_scanner_inbox_descriptor(descriptor: int) -> None:
    opened = os.fstat(descriptor)
    if (
        not stat.S_ISREG(opened.st_mode)
        or not _scanner_inbox_has_single_link(opened)
        or _scanner_inbox_identity(opened) is None
    ):
        raise OSError("scanner inbox is not an identified single-link regular file")


def _open_scanner_inbox(target: Path, flags: int, *, create: bool = False) -> int:
    """Open the inbox through held parent descriptors with no-follow authority."""
    parent, name, identities = _open_scanner_inbox_parent(target, create=create)
    safe_flags = dirfd_mod.file_flags(flags | getattr(os, "O_NONBLOCK", 0))
    try:
        try:
            descriptor = os.open(name, safe_flags, dir_fd=parent)
        except FileNotFoundError:
            if not create:
                raise
            descriptor = os.open(name, safe_flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
        try:
            _validate_scanner_inbox_descriptor(descriptor)
            if not _scanner_inbox_parent_is_current(target, identities):
                raise OSError("scanner inbox parent changed while opening")
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise
    finally:
        os.close(parent)


def _validate_scanner_inbox_at(parent: int, name: str, *, missing_ok: bool) -> None:
    try:
        descriptor = os.open(name, dirfd_mod.file_flags(_INBOX_READ_MODE), dir_fd=parent)
    except FileNotFoundError:
        if missing_ok:
            return
        raise
    try:
        _validate_scanner_inbox_descriptor(descriptor)
    finally:
        os.close(descriptor)


def _validate_scanner_inbox_name_matches_descriptor(parent: int, name: str, descriptor: int) -> None:
    """Require a no-follow name lookup to still identify the held descriptor."""
    _validate_scanner_inbox_descriptor(descriptor)
    expected_identity = _scanner_inbox_identity(os.fstat(descriptor))
    assert expected_identity is not None
    candidate = os.open(name, dirfd_mod.file_flags(_INBOX_READ_MODE), dir_fd=parent)
    try:
        try:
            _validate_scanner_inbox_descriptor(candidate)
        except OSError as exc:
            raise OSError("temporary scanner inbox changed before replacement") from exc
        if _scanner_inbox_identity(os.fstat(candidate)) != expected_identity:
            raise OSError("temporary scanner inbox changed before replacement")
    finally:
        os.close(candidate)


def _fsync_scanner_inbox_parent(parent: int) -> None:
    """Durably record an inbox replacement when the platform supports directory fsync."""
    try:
        os.fsync(parent)
    except OSError as exc:
        unsupported = {
            errno.EINVAL,
            getattr(errno, "ENOTSUP", errno.EINVAL),
            getattr(errno, "EOPNOTSUPP", errno.EINVAL),
        }
        if exc.errno not in unsupported:
            raise


def _scanner_inbox_temp_name() -> str:
    return f".inbox.{uuid4().hex}.tmp"


def _write_scanner_inbox_temp(parent: int, data: bytes) -> tuple[str, int]:
    """Write and retain one validated temporary inbox object."""
    name = _scanner_inbox_temp_name()
    descriptor = os.open(name, dirfd_mod.file_flags(_INBOX_TEMP_MODE), 0o600, dir_fd=parent)
    try:
        with os.fdopen(os.dup(descriptor), "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _validate_scanner_inbox_descriptor(descriptor)
        return name, descriptor
    except BaseException:
        os.close(descriptor)
        try:
            os.unlink(name, dir_fd=parent)
        except FileNotFoundError:
            pass
        raise


def _scanner_inbox_descriptor_bytes(descriptor: int) -> bytes:
    """Read the retained regular inbox object for a rollback snapshot."""
    _validate_scanner_inbox_descriptor(descriptor)
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    total = 0
    while chunk := os.read(descriptor, 1024 * 1024):
        total += len(chunk)
        if total > _SCANNER_INPUT_TOTAL_LIMIT_BYTES:
            raise ScannerInputLimitExceeded(f"scanner inbox exceeds {_SCANNER_INPUT_TOTAL_LIMIT_BYTES} byte read limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _restore_scanner_inbox_from_snapshot(parent: int, name: str, data: bytes) -> None:
    """Restore a failed publication, retrying if a rollback temp is substituted."""
    for _attempt in range(3):
        temporary_name, temporary = _write_scanner_inbox_temp(parent, data)
        try:
            os.replace(temporary_name, name, src_dir_fd=parent, dst_dir_fd=parent)
            temporary_name = ""
            try:
                _validate_scanner_inbox_name_matches_descriptor(parent, name, temporary)
            except OSError:
                continue
            return
        finally:
            os.close(temporary)
            if temporary_name:
                try:
                    os.unlink(temporary_name, dir_fd=parent)
                except FileNotFoundError:
                    pass
    _remove_scanner_inbox_at(parent, name)
    _fsync_scanner_inbox_parent(parent)
    raise OSError("scanner inbox rollback could not restore its retained snapshot")


def _remove_scanner_inbox_at(parent: int, name: str) -> None:
    """Restore a previously missing inbox after a failed first publication."""
    try:
        os.unlink(name, dir_fd=parent)
    except FileNotFoundError:
        pass
    _validate_scanner_inbox_at(parent, name, missing_ok=True)


def _write_scanner_inbox_bytes(target: Path, data: bytes) -> None:
    """Atomically publish complete inbox bytes through a held no-follow parent."""
    _require_scanner_descriptor_operations()
    with _scanner_inbox_run_lock(target), _scanner_inbox_writer_lock(target):
        _write_scanner_inbox_bytes_locked(target, data)


def _write_scanner_inbox_bytes_locked(target: Path, data: bytes) -> None:
    """Publish complete inbox bytes while holding the run-wide and writer locks."""
    _verify_scanner_inbox_run_lock(target)
    _verify_scanner_inbox_writer_lock(target)
    parent, name, identities = _open_scanner_inbox_parent(target, create=True)
    temporary_name = _scanner_inbox_temp_name()
    temporary = -1
    previous = -1
    previous_bytes = b""
    rollback_required = False
    try:
        try:
            previous = os.open(name, dirfd_mod.file_flags(_INBOX_READ_MODE), dir_fd=parent)
        except FileNotFoundError:
            pass
        else:
            _validate_scanner_inbox_descriptor(previous)
            previous_bytes = _scanner_inbox_descriptor_bytes(previous)
        temporary_name, temporary = _write_scanner_inbox_temp(parent, data)
        if not _scanner_inbox_parent_is_current(target, identities):
            raise OSError("scanner inbox parent changed before replacement")
        _validate_scanner_inbox_name_matches_descriptor(parent, temporary_name, temporary)
        rollback_required = True
        os.replace(temporary_name, name, src_dir_fd=parent, dst_dir_fd=parent)
        temporary_name = ""
        _validate_scanner_inbox_name_matches_descriptor(parent, name, temporary)
        if not _scanner_inbox_parent_is_current(target, identities):
            raise OSError("scanner inbox parent changed during replacement")
        _fsync_scanner_inbox_parent(parent)
        rollback_required = False
    except BaseException:
        if rollback_required:
            if previous != -1:
                _restore_scanner_inbox_from_snapshot(parent, name, previous_bytes)
            else:
                _remove_scanner_inbox_at(parent, name)
            _fsync_scanner_inbox_parent(parent)
        raise
    finally:
        if previous != -1:
            os.close(previous)
        if temporary != -1:
            os.close(temporary)
        if temporary_name:
            try:
                os.unlink(temporary_name, dir_fd=parent)
            except FileNotFoundError:
                pass
        os.close(parent)


def _scanner_inbox_bytes(target: Path) -> bytes:
    """Read a regular inbox through a held no-follow parent descriptor."""
    try:
        descriptor = _open_scanner_inbox(target, os.O_RDONLY)
    except FileNotFoundError:
        return b""
    try:
        with os.fdopen(os.dup(descriptor), "rb") as handle:
            descriptor = -1
            chunks: list[bytes] = []
            total = 0
            while chunk := handle.read(1024 * 1024):
                total += len(chunk)
                if total > _SCANNER_INPUT_TOTAL_LIMIT_BYTES:
                    raise ScannerInputLimitExceeded(
                        f"scanner inbox exceeds {_SCANNER_INPUT_TOTAL_LIMIT_BYTES} byte read limit"
                    )
                chunks.append(chunk)
            return b"".join(chunks)
    finally:
        if descriptor != -1:
            os.close(descriptor)


def _snapshot_scanner_inbox(target: Path) -> _ScannerInboxSnapshot:
    """Capture the pre-run inbox in one bounded read, or fail loudly.

    Returns raw bytes, parsed rows, an existence flag, and stable before/after
    fstat identity. Every OSError — including the typed read limit — propagates
    so callers abort before launching a scanner instead of degrading to an
    empty snapshot that rollback would then publish over the real inbox.
    """
    try:
        descriptor = _open_scanner_inbox(target, os.O_RDONLY)
    except FileNotFoundError:
        return _ScannerInboxSnapshot(raw=b"", rows=[], exists=False, identity=None)
    try:
        with os.fdopen(os.dup(descriptor), "rb") as handle:
            before = os.fstat(descriptor)
            chunks: list[bytes] = []
            total = 0
            while chunk := handle.read(1024 * 1024):
                total += len(chunk)
                if total > _SCANNER_INPUT_TOTAL_LIMIT_BYTES:
                    raise ScannerInputLimitExceeded(
                        f"scanner inbox exceeds {_SCANNER_INPUT_TOTAL_LIMIT_BYTES} byte read limit"
                    )
                chunks.append(chunk)
            after = os.fstat(descriptor)
        if (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_nlink,
            before.st_size,
            before.st_mtime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_nlink,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise OSError("scanner inbox changed while snapshotting")
        raw = b"".join(chunks)
        if len(raw) != before.st_size:
            raise OSError("scanner inbox changed while snapshotting")
        return _ScannerInboxSnapshot(
            raw=raw,
            rows=_bounded_jsonl_rows(raw),
            exists=True,
            identity=_scanner_inbox_identity(before),
            size=before.st_size,
            mtime_ns=before.st_mtime_ns,
        )
    finally:
        os.close(descriptor)


def _revalidate_scanner_inbox_snapshot(target: Path, snapshot: _ScannerInboxSnapshot) -> None:
    """Refuse to launch unless the live inbox still matches its pre-run snapshot.

    Runs under ``_scanner_inbox_run_lock`` immediately before launch and checks
    the full identity — device, inode, size, mtime_ns — plus the bytes-read
    length against what was snapshotted, so a same-UID writer that replaced or
    modified the inbox in the gap aborts the run instead of having its rows
    stamped as scanner-created or clobbered by rollback.
    """
    _verify_scanner_inbox_run_lock(target)
    try:
        descriptor = _open_scanner_inbox(target, os.O_RDONLY)
    except FileNotFoundError as exc:
        if snapshot.exists:
            raise OSError("scanner inbox vanished since its pre-run snapshot") from exc
        return
    try:
        opened = os.fstat(descriptor)
        if not snapshot.exists:
            raise OSError("scanner inbox appeared since its pre-run snapshot")
        if snapshot.identity is None or _scanner_inbox_identity(opened) != snapshot.identity:
            raise OSError("scanner inbox changed since its pre-run snapshot")
        if snapshot.size is not None and opened.st_size != snapshot.size:
            raise OSError("scanner inbox changed since its pre-run snapshot")
        if snapshot.mtime_ns is not None and opened.st_mtime_ns != snapshot.mtime_ns:
            raise OSError("scanner inbox changed since its pre-run snapshot")
        live_raw = _scanner_inbox_descriptor_bytes(descriptor)
    finally:
        os.close(descriptor)
    if len(live_raw) != len(snapshot.raw) or live_raw != snapshot.raw:
        raise OSError("scanner inbox content changed since its pre-run snapshot")


def _bounded_jsonl_rows(raw: bytes) -> list[bytes]:
    """Split JSONL rows and reject any single record over the byte limit."""
    rows = _raw_jsonl_rows(raw)
    for row in rows:
        if len(row) > _SCANNER_RECORD_LIMIT_BYTES:
            raise ScannerInputLimitExceeded(
                f"scanner record exceeds {_SCANNER_RECORD_LIMIT_BYTES} byte per-record limit"
            )
    return rows


def _append_scanner_inbox_bytes(target: Path, data: bytes) -> None:
    """Append scanner records by atomically publishing complete inbox bytes."""
    _require_scanner_descriptor_operations()
    with _scanner_inbox_run_lock(target), _scanner_inbox_writer_lock(target):
        existing = _scanner_inbox_bytes(target)
        separator = b"\n" if existing and not existing.endswith((b"\n", b"\r")) else b""
        _write_scanner_inbox_bytes(target, existing + separator + data)


def _restore_scanner_inbox_bytes(target: Path, data: bytes, exists: bool) -> None:
    """Restore the scanner inbox transaction to its exact pre-publication state."""
    _require_scanner_descriptor_operations()
    if exists:
        _write_scanner_inbox_bytes(target, data)
        return
    with _scanner_inbox_run_lock(target), _scanner_inbox_writer_lock(target):
        _verify_scanner_inbox_run_lock(target)
        _verify_scanner_inbox_writer_lock(target)
        parent, name, identities = _open_scanner_inbox_parent(target, create=True)
        try:
            if not _scanner_inbox_parent_is_current(target, identities):
                raise OSError("scanner inbox parent changed during restoration")
            _remove_scanner_inbox_at(parent, name)
            _fsync_scanner_inbox_parent(parent)
        finally:
            os.close(parent)


def _require_scanner_inbox_identity(parent: int, name: str, identity: tuple[int, int]) -> None:
    """Refuse rollback when the live inbox inode differs from its snapshot.

    Same-inode content changes are intentionally restorable here: the scanner
    child itself may rewrite the inbox in place, and a failed run must roll
    those rows back. Third-party writers are excluded by holding
    ``_scanner_inbox_run_lock`` from snapshot through rollback.
    """
    try:
        current = os.open(name, dirfd_mod.file_flags(_INBOX_READ_MODE), dir_fd=parent)
    except FileNotFoundError as exc:
        raise OSError("scanner inbox vanished since its pre-run snapshot") from exc
    try:
        opened = os.fstat(current)
        if _scanner_inbox_identity(opened) != identity:
            raise OSError("scanner inbox changed since its pre-run snapshot; refusing rollback")
    finally:
        os.close(current)


def _restore_scanner_inbox_snapshot_direct(
    target: Path,
    data: _ScannerInboxSnapshot | bytes,
    exists: bool = True,
) -> None:
    """Recover a scanner transaction without re-entering its publication wrapper.

    When ``data`` is a full snapshot, a missing pre-run inbox is restored as
    missing and rollback refuses any inbox whose inode no longer matches the
    snapshotted one.
    """
    _require_scanner_descriptor_operations()
    with _scanner_inbox_run_lock(target), _scanner_inbox_writer_lock(target):
        _verify_scanner_inbox_run_lock(target)
        _verify_scanner_inbox_writer_lock(target)
        parent, name, identities = _open_scanner_inbox_parent(target, create=True)
        try:
            if not _scanner_inbox_parent_is_current(target, identities):
                raise OSError("scanner inbox parent changed during restoration")
            snapshot_exists = exists
            snapshot_identity: tuple[int, int] | None = None
            if isinstance(data, _ScannerInboxSnapshot):
                payload = data.raw
                snapshot_exists = data.exists
                snapshot_identity = data.identity
            else:
                payload = data
            if snapshot_exists:
                if snapshot_identity is not None:
                    _require_scanner_inbox_identity(parent, name, snapshot_identity)
                _restore_scanner_inbox_from_snapshot(parent, name, payload)
            else:
                _remove_scanner_inbox_at(parent, name)
            _fsync_scanner_inbox_parent(parent)
        finally:
            os.close(parent)


def _scanner_inbox_imports(target: Path) -> list[dict[str, Any]]:
    return [
        item for raw in _bounded_jsonl_rows(_scanner_inbox_bytes(target)) if (item := _raw_row_object(raw)) is not None
    ]


def _scanner_import_counts(target: Path) -> dict[str, Any]:
    try:
        records = _scanner_inbox_imports(target)
    except OSError:
        records = []
    imports = [
        item
        for item in records
        if item.get("status", "pending") == "pending" and isinstance(item.get("text"), str) and item["text"].strip()
    ]
    return ledger_mod._import_counts(imports)
