"""Scanner child sandboxing, run-directory authority, artifact publication, and run execution."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import shutil
import stat
import tempfile

from collections.abc import Callable, Iterator, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .. import proc as proc_mod
from . import constants, helpers, inbox_lock, ledger as ledger_mod, config as config_mod, scanner_errors
from .scanner_platform import require_scanner_descriptor_operations as _require_scanner_descriptor_operations
from . import scanner_inbox as inbox_mod


class ScannerSnapshotLimitExceeded(OSError):
    """Typed failure when a rollback snapshot of a run artifact is oversized."""


_SCANNER_SNAPSHOT_LIMIT_BYTES = proc_mod.MAX_CAPTURE_BYTES * 4


class _ScannerRunProof:
    """Non-serialized verifier capability for one completed built-in scanner run."""

    def __init__(self, *, scanner: dict[str, Any], run_id: str) -> None:
        self.scanner = dict(scanner)
        self.run_id = run_id


_SCANNER_RUN_PROOFS: dict[int, _ScannerRunProof] = {}


class _ScannerRunDirectoryAuthority:
    """Retained descriptor authority for files belonging to one scanner run."""

    def __init__(self, *, root: int, directory: int, run_id: str) -> None:
        self.root = root
        self.directory = directory
        self.run_id = run_id


_SCANNER_RUN_DIRECTORY_AUTHORITIES: dict[int, _ScannerRunDirectoryAuthority] = {}

_SCANNER_RUN_PUBLICATION_SNAPSHOTS: dict[int, dict[str, Any]] = {}

_SCANNER_CHILD_ENV_ALLOWLIST = (
    # Command resolution and locale.
    "PATH",
    "PATHEXT",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LANGUAGE",
    "TZ",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    # Scratch space. Without these a child falls back to a system temp dir it
    # may not be allowed to write.
    "TMPDIR",
    "TEMP",
    "TMP",
    # Identity that git and gh read directly instead of through HOME.
    "USER",
    "LOGNAME",
    # Credentials the shipped scanners genuinely need. `handoff-ingest` shells
    # out to `gh`, and git-over-ssh remotes need the agent socket.
    "SSH_AUTH_SOCK",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GH_HOST",
    "GH_CONFIG_DIR",
    # Network egress.
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

# Sandboxed in the child so `component_paths.data_root()` can never resolve to
# the verifier authority store. Nothing on the allowlist above may reach it.
_SCANNER_CHILD_ENV_SANDBOXED = (
    "HOME",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "LOCALAPPDATA",
    "APPDATA",
)


def _parent_gh_config_dir() -> str | None:
    """Resolve the operator's existing `gh` config dir, which the sandboxed HOME hides."""
    configured = os.environ.get("GH_CONFIG_DIR")
    if configured:
        return configured
    config_home = os.environ.get("XDG_CONFIG_HOME")
    if config_home:
        candidate = Path(config_home) / "gh"
    else:
        home = os.environ.get("HOME")
        if not home:
            return None
        candidate = Path(home) / ".config" / "gh"
    try:
        if not candidate.is_dir():
            return None
    except OSError:
        return None
    return str(candidate)


def _scanner_child_environment(sandbox: Path) -> dict[str, str]:
    """Build the child env: an explicit allowlist plus HOME/XDG paths inside ``sandbox``.

    The sandbox is what keeps `component_paths.data_root()` in the child away
    from the verifier authority store. Everything a shipped scanner needs that
    would otherwise be lost with HOME is passed explicitly: `gh` credentials
    (`GH_TOKEN`/`GITHUB_TOKEN`, or `GH_CONFIG_DIR` pointed at the operator's
    real `gh` config, which holds no Brigade authority), `SSH_AUTH_SOCK`,
    `USER`/`LOGNAME`, `TMPDIR`, and proxy settings.
    """
    env = {key: value for key in _SCANNER_CHILD_ENV_ALLOWLIST if (value := os.environ.get(key))}
    data_home = sandbox / ".local" / "share"
    config_home = sandbox / ".config"
    cache_home = sandbox / ".cache"
    state_home = sandbox / ".local" / "state"
    for directory in (data_home, config_home, cache_home, state_home):
        directory.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(sandbox)
    env["XDG_DATA_HOME"] = str(data_home)
    env["XDG_CONFIG_HOME"] = str(config_home)
    env["XDG_CACHE_HOME"] = str(cache_home)
    env["XDG_STATE_HOME"] = str(state_home)
    # The detached update refresh outlives the child and would recreate the
    # sandbox after it is removed when it writes its cache file.
    env["BRIGADE_NO_UPDATE_CHECK"] = "1"
    if "GH_CONFIG_DIR" not in env:
        gh_config = _parent_gh_config_dir()
        if gh_config is not None:
            env["GH_CONFIG_DIR"] = gh_config
    return env


def _seed_child_authority_store(target: Path, env: dict[str, str]) -> None:
    """Give a Brigade child the parent's directory bindings inside its own sandbox.

    The copy is re-signed with an ephemeral sandbox key. Nothing the child
    signs there is authority for the parent. ``BRIGADE_AUTHORITY_KEY_FILE``
    stays off the child env allowlist.
    """
    try:
        _path, payload = ledger_mod._read_external_directory_authority(target)
    except OSError:
        return
    if payload is None:
        return
    try:
        from .. import authority_key

        ephemeral = authority_key.generate_key(env=env, workspace=target)
        child_path = ledger_mod._directory_authority_store_path(target, env=env)
        ledger_mod._write_external_directory_authority(
            child_path, payload, env=env, key_material=ephemeral, workspace=target
        )
    except OSError:
        return


@contextlib.contextmanager
def _scanner_child_environment_sandbox(target: Path | None = None) -> Iterator[dict[str, str]]:
    """Yield a child env whose sandbox directory is removed when the child exits."""
    sandbox = Path(tempfile.mkdtemp(prefix="brigade-scanner-child-"))
    try:
        env = _scanner_child_environment(sandbox)
        if target is not None:
            _seed_child_authority_store(target, env)
        yield env
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def _prebind_child_visible_directories(target: Path) -> None:
    """Create and bind workspace directories before a child could create them first.

    Scanner children run with a sandboxed HOME, so a directory they create is
    bound only in their throwaway store and the verifier would later refuse it.
    The parent creates and binds those directories up front instead, which keeps
    #871's rule that an unbound pre-existing directory is never adopted.
    """
    try:
        descriptor = ledger_mod._open_import_proof_directory(target, create=True)
    except OSError:
        return
    os.close(descriptor)


_SCANNER_RUNS_COMPONENTS = (".brigade", "scanners", "runs")


def _scanner_runs_root_operator_message(target: Path, reason: str) -> str:
    """Return a fail-closed operator message for an unsafe unbound runs root."""
    path = helpers._scanner_runs_root(target)
    return (
        f"scanner runs directory {path} exists but is unbound and cannot be "
        f"migrated safely: {reason}. Move or remove that directory, then run "
        f"`brigade work scanners doctor --target {target}`."
    )


def _scanner_runs_directory_is_bound(target: Path, extra: tuple[str, ...] = ()) -> bool:
    """Return whether the runs root (or a child) has an external authority record."""
    _path, payload = ledger_mod._read_external_directory_authority(target)
    directories = payload.get("directories") if isinstance(payload, dict) else None
    if not isinstance(directories, dict):
        return False
    return ledger_mod._directory_authority_scope(_SCANNER_RUNS_COMPONENTS + extra) in directories


def _scanner_path_red_flag(metadata: os.stat_result) -> str | None:
    """Return an adoption red-flag reason, or None when the inode is operator-owned.

    POSIX ownership and mode bits are not a containment signal on Windows.
    Reparse points are already refused by the dirfd walk (``nt_dirfd``).
    """
    if not stat.S_ISDIR(metadata.st_mode):
        return "not a directory"
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return None
    if metadata.st_uid != geteuid():
        return "owned by a foreign uid"
    if metadata.st_mode & 0o002:
        return "world-writable"
    getegid = getattr(os, "getegid", None)
    getgid = getattr(os, "getgid", None)
    if (
        metadata.st_mode & 0o020
        and getegid is not None
        and getgid is not None
        and metadata.st_gid not in {getegid(), getgid()}
    ):
        return "group-writable by a foreign gid"
    return None


def _scanner_runs_dirfd_is_symlink_error(exc: OSError) -> bool:
    """Return whether a dirfd walk failed because a component is not a real directory."""
    if getattr(exc, "errno", None) in {errno.ELOOP, errno.ENOTDIR}:
        return True
    detail = str(exc).strip().lower()
    return any(token in detail for token in ("reparse", "symlink", "not a directory", "not a single contained name"))


def _bind_released_unbound_scanner_runs_root(target: Path) -> str:
    """Bind a released pre-authority runs root without adopting child trees.

    Returns ``missing`` when the directory is absent, ``bound`` when a record
    already exists, or ``repaired`` after writing a fresh root-only binding.
    Child run directories and receipts stay untrusted. An existing tree that
    is foreign-owned, world-writable, or reached through a symlink fails
    closed. This is not the #1036 legacy adoption fallback.

    Descriptor-relative scanner operations are unavailable on Windows. When
    no platform dirfd exists and the tree is absent, return ``missing`` so
    first-create paths such as ``operator quickstart`` can proceed.
    """
    _require_scanner_descriptor_operations()
    if _scanner_runs_directory_is_bound(target):
        return "bound"
    if not ledger_mod._dirfd_available():
        if not helpers._scanner_runs_root(target).exists():
            return "missing"
        raise OSError("descriptor-relative directory authority operations are unavailable")
    descriptor = ledger_mod._open_directory_nofollow(target.expanduser().resolve())
    opened = [descriptor]
    try:
        for component in _SCANNER_RUNS_COMPONENTS:
            try:
                child = ledger_mod._dirfd_open_dir(opened[-1], component)
            except FileNotFoundError:
                return "missing"
            except OSError as exc:
                if _scanner_runs_dirfd_is_symlink_error(exc):
                    raise OSError(
                        _scanner_runs_root_operator_message(target, "path contains a symlink or is not a directory")
                    ) from exc
                raise
            opened.append(child)
            flag = _scanner_path_red_flag(os.fstat(child))
            if flag is not None:
                raise OSError(_scanner_runs_root_operator_message(target, flag))
        ledger_mod._record_external_directory_authority(
            target,
            _SCANNER_RUNS_COMPONENTS,
            opened[-1],
            workspace=ledger_mod._directory_identity(opened[0]),
        )
        return "repaired"
    finally:
        for handle in reversed(opened):
            os.close(handle)


def _scanner_runs_directory_failure_message(target: Path, exc: OSError) -> str:
    """Render a traceback-free operator error for a runs-dir open failure."""
    detail = str(exc).strip() or exc.__class__.__name__
    if "unbound and cannot be migrated safely" in detail:
        return detail
    return f"scanner runs directory is unavailable: {detail}. Run `brigade work scanners doctor --target {target}`."


def _open_scanner_runs_directory(target: Path, *, create: bool) -> int:
    """Open the verifier-owned scanner-runs root.

    A pre-existing unbound tree is never adopted as scheduling authority
    (#1036). There is no OSError fallback into legacy child adoption.
    Create binds only a verifier-owned, uncompromised released root so a
    pre-0.27 workspace can keep sweeping.
    """
    _require_scanner_descriptor_operations()
    if create:
        _bind_released_unbound_scanner_runs_root(target)
    return ledger_mod._open_verifier_owned_directory(
        target,
        components=_SCANNER_RUNS_COMPONENTS,
        anchor_name=".runs.authority.json",
        create=create,
    )


def _validate_scanner_run_directory(authority: _ScannerRunDirectoryAuthority) -> None:
    if not ledger_mod._dirfd_available():
        raise OSError("descriptor-relative scanner run validation is unavailable")
    opened = os.fstat(authority.directory)
    named_fd = ledger_mod._dirfd_open_dir(authority.root, authority.run_id)
    try:
        named = os.fstat(named_fd)
    finally:
        os.close(named_fd)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or not stat.S_ISDIR(named.st_mode)
        or (
            opened.st_dev,
            opened.st_ino,
        )
        != (named.st_dev, named.st_ino)
    ):
        raise OSError("scanner run directory no longer matches its held descriptor")


def _open_scanner_run_directory(target: Path, run_id: str) -> _ScannerRunDirectoryAuthority:
    root = _open_scanner_runs_directory(target, create=True)
    directory = -1
    try:
        ledger_mod._dirfd_mkdir(root, run_id)
        directory = ledger_mod._dirfd_open_dir(root, run_id)
        authority = _ScannerRunDirectoryAuthority(root=root, directory=directory, run_id=run_id)
        _validate_scanner_run_directory(authority)
        ledger_mod._record_verifier_owned_directory(
            target,
            components=(".brigade", "scanners", "runs", run_id),
            directory=directory,
        )
        return authority
    except BaseException:
        if directory != -1:
            os.close(directory)
        os.close(root)
        raise


def _validate_scanner_run_file(parent: int, name: str, descriptor: int) -> None:
    if not ledger_mod._dirfd_available():
        raise OSError("descriptor-relative scanner run file validation is unavailable")
    opened = os.fstat(descriptor)
    named = ledger_mod._dirfd_stat(parent, name)
    if (
        not stat.S_ISREG(opened.st_mode)
        or opened.st_nlink != 1
        or not stat.S_ISREG(named.st_mode)
        or named.st_nlink != 1
        or (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_nlink)
        != (named.st_dev, named.st_ino, named.st_mode, named.st_nlink)
    ):
        raise OSError("scanner run file no longer matches its held descriptor")


def _scanner_run_file_open_flags(*, write: bool) -> int:
    """Return no-follow file flags; Windows dirfd helpers ignore unknown POSIX bits."""
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if write:
        return os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags
    return os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | flags


def _write_scanner_run_file(
    authority: _ScannerRunDirectoryAuthority,
    name: str,
    data: bytes,
    *,
    after_publish: Callable[[int], None] | None = None,
) -> None:
    """Failure-atomically publish one scanner artifact below a retained run descriptor."""
    _validate_scanner_run_directory(authority)
    existing = -1
    descriptor = -1
    previous_raw = b""
    previous_exists = False
    temporary_name = f".{name}.{uuid4().hex}.tmp"
    try:
        try:
            existing = ledger_mod._dirfd_open_file(
                authority.directory,
                name,
                _scanner_run_file_open_flags(write=False),
            )
        except FileNotFoundError:
            pass
        else:
            _validate_scanner_run_file(authority.directory, name, existing)
            snapshot_chunks: list[bytes] = []
            snapshot_total = 0
            while chunk := os.read(existing, 1024 * 1024):
                snapshot_total += len(chunk)
                if snapshot_total > _SCANNER_SNAPSHOT_LIMIT_BYTES:
                    raise ScannerSnapshotLimitExceeded(
                        f"scanner run artifact exceeds {_SCANNER_SNAPSHOT_LIMIT_BYTES} byte snapshot limit"
                    )
                snapshot_chunks.append(chunk)
            previous_raw = b"".join(snapshot_chunks)
            previous_exists = True
        descriptor = ledger_mod._dirfd_open_file(
            authority.directory,
            temporary_name,
            _scanner_run_file_open_flags(write=True),
            0o600,
        )
        with os.fdopen(os.dup(descriptor), "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _validate_scanner_run_file(authority.directory, temporary_name, descriptor)
        _validate_scanner_run_directory(authority)
        ledger_mod._dirfd_replace(authority.directory, temporary_name, name)
        _validate_scanner_run_file(authority.directory, name, descriptor)
        ledger_mod._dirfd_fsync(authority.directory)
        if after_publish is not None:
            after_publish(descriptor)
    except ScannerSnapshotLimitExceeded:
        # The pre-existing artifact was never snapshotted, so rollback must not
        # touch it; release the descriptors and surface the typed failure.
        if existing != -1:
            os.close(existing)
            existing = -1
        if descriptor != -1:
            os.close(descriptor)
            descriptor = -1
        raise
    except BaseException:
        try:
            ledger_mod._dirfd_unlink(authority.directory, temporary_name)
        except FileNotFoundError:
            pass
        _restore_scanner_run_file_snapshot(authority, name, previous_raw, previous_exists)
        raise
    finally:
        if existing != -1:
            os.close(existing)
        if descriptor != -1:
            os.close(descriptor)


def _restore_scanner_run_file_snapshot(
    authority: _ScannerRunDirectoryAuthority, name: str, data: bytes, exists: bool
) -> None:
    """Restore a producer artifact through the same retained run authority."""
    if not exists:
        try:
            ledger_mod._dirfd_unlink(authority.directory, name)
        except FileNotFoundError:
            pass
        ledger_mod._dirfd_fsync(authority.directory)
        return
    for _attempt in range(3):
        temporary_name = f".{name}.{uuid4().hex}.tmp"
        descriptor = -1
        try:
            descriptor = ledger_mod._dirfd_open_file(
                authority.directory,
                temporary_name,
                _scanner_run_file_open_flags(write=True),
                0o600,
            )
            with os.fdopen(os.dup(descriptor), "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _validate_scanner_run_file(authority.directory, temporary_name, descriptor)
            ledger_mod._dirfd_replace(authority.directory, temporary_name, name)
            temporary_name = ""
            _validate_scanner_run_file(authority.directory, name, descriptor)
            ledger_mod._dirfd_fsync(authority.directory)
            return
        except OSError:
            pass
        finally:
            if descriptor != -1:
                os.close(descriptor)
            if temporary_name:
                try:
                    ledger_mod._dirfd_unlink(authority.directory, temporary_name)
                except FileNotFoundError:
                    pass
    raise OSError("scanner run artifact rollback could not restore its retained snapshot")


def _apply_scanner_publication_snapshot(snapshot: dict[str, Any], *, owned: Sequence[str] = ()) -> None:
    """Restore inbox, proofs, and file bindings captured before a scanner publication."""
    target = snapshot["target"]
    if not isinstance(target, Path):
        raise OSError("scanner publication snapshot is missing its target")
    proof_items = snapshot.get("proof_items")
    owned_scopes = list(owned)
    if isinstance(proof_items, list) and proof_items:
        ledger_mod._remove_persisted_import_proofs(target, proof_items)
        owned_scopes.extend(ledger_mod._persisted_import_proof_scopes(proof_items))
    inbox = snapshot.get("inbox")
    inbox_exists = bool(snapshot.get("inbox_exists"))
    if isinstance(inbox, bytes):
        inbox_mod._restore_scanner_inbox_bytes(target, inbox, inbox_exists)
    files = snapshot.get("files")
    if not isinstance(files, dict) and files is not None:
        raise OSError("scanner publication snapshot file bindings are malformed")
    ledger_mod._restore_external_file_authorities(target, files, owned=owned_scopes)


def _write_scanner_run_receipt(run: dict[str, Any]) -> None:
    authority = _SCANNER_RUN_DIRECTORY_AUTHORITIES.get(id(run))
    if authority is None:
        raise OSError("scanner run directory authority is unavailable")
    data = (json.dumps(run, indent=2, sort_keys=True) + "\n").encode("utf-8")
    target_value = run.get("target")
    target = Path(target_value) if isinstance(target_value, str) and target_value else None
    bind = target is not None
    prior_files = ledger_mod._snapshot_external_file_authorities(target) if target is not None else None

    def after_publish(descriptor: int) -> None:
        if not bind or target is None:
            return
        ledger_mod._record_verifier_owned_file(
            target,
            components=(".brigade", "scanners", "runs", authority.run_id, "receipt.json"),
            descriptor=descriptor,
            data=data,
        )

    receipt_scope = ledger_mod._directory_authority_scope(
        (".brigade", "scanners", "runs", authority.run_id, "receipt.json")
    )
    try:
        _write_scanner_run_file(authority, "receipt.json", data, after_publish=after_publish)
    except BaseException:
        if bind and target is not None:
            snapshot = _SCANNER_RUN_PUBLICATION_SNAPSHOTS.pop(id(run), None)
            try:
                if snapshot is not None:
                    _apply_scanner_publication_snapshot(snapshot, owned=[receipt_scope])
                else:
                    ledger_mod._restore_external_file_authorities(target, prior_files, owned=[receipt_scope])
            except OSError as exc:
                raise OSError("scanner receipt binding rollback could not restore its retained snapshot") from exc
        raise
    else:
        _SCANNER_RUN_PUBLICATION_SNAPSHOTS.pop(id(run), None)


def _release_scanner_run_directory_authority(run: dict[str, Any]) -> None:
    _SCANNER_RUN_PUBLICATION_SNAPSHOTS.pop(id(run), None)
    authority = _SCANNER_RUN_DIRECTORY_AUTHORITIES.pop(id(run), None)
    if authority is not None:
        os.close(authority.directory)
        os.close(authority.root)


def _register_scanner_run_proof(scanner: dict[str, Any], run: dict[str, Any]) -> None:
    """Keep authority for a completed built-in scan outside its serialized row bytes."""
    run_id = run.get("run_id")
    if run.get("status") == "completed" and run.get("exit_code") == 0 and isinstance(run_id, str) and run_id:
        _SCANNER_RUN_PROOFS[id(run)] = _ScannerRunProof(scanner=scanner, run_id=run_id)


def _scanner_run_proof(scanner: dict[str, Any], run: dict[str, Any]) -> _ScannerRunProof | None:
    """Return a capability only for this exact verifier-owned scanner run object."""
    proof = _SCANNER_RUN_PROOFS.get(id(run))
    if proof is None or proof.run_id != run.get("run_id") or proof.scanner != scanner:
        return None
    return proof


def _record_scanner_import_proof(scanner: dict[str, Any], run: dict[str, Any], item: dict[str, Any]) -> None:
    """Persist the verifier's content binding outside the imported row itself."""
    proof_data = run.setdefault(
        "self_import_proofs",
        {
            "scanner_id": scanner.get("id"),
            "source": scanner.get("source"),
            "scanner": dict(scanner),
            "imports": [],
        },
    )
    if isinstance(proof_data, dict) and isinstance(proof_data.get("imports"), list):
        proof_data["imports"].append(
            {
                "id": item.get("id"),
                "content_hash": ledger_mod._locally_stamped_import_content_hash(item),
            }
        )


def _scanner_output_snapshot(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    if not path.exists():
        return {"path": str(path), "exists": False}
    stat = path.stat()
    return {
        "path": str(path),
        "exists": True,
        "is_dir": path.is_dir(),
        "size": stat.st_size if path.is_file() else None,
        "mtime": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
    }


def _scanner_run_summary(text: str, limit: int = 1200) -> str:
    rendered = text.strip()
    if len(rendered) <= limit:
        return rendered
    return rendered[: limit - 3].rstrip() + "..."


def _scanner_run_receipt_path(run: dict[str, Any]) -> str | None:
    path = run.get("path")
    if isinstance(path, str) and path.strip():
        return str(Path(path) / "receipt.json")
    return None


def _trusted_builtin_scanner(scanner: dict[str, Any]) -> bool:
    """Return whether verifier-owned scanner configuration authorizes privileged fields."""
    normalized = _normalized_scanner_configuration(scanner)
    if normalized is None:
        return False
    for trusted in constants.SCANNER_DEFAULTS:
        if normalized == _normalized_scanner_configuration(trusted):
            return True
    return False


def _normalized_scanner_configuration(scanner: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize every scanner field that can affect privileged self-import behavior."""
    required = ("id", "source", "command", "cadence", "enabled", "timeout", "output_path", "conflict_window")
    optional = ("cwd", "import_path", "import_format")
    if set(scanner) - {*required, *optional} or any(field not in scanner for field in required):
        return None
    normalized: dict[str, Any] = {}
    for field in ("id", "source", "command", "cadence", "output_path", "conflict_window"):
        value = scanner.get(field)
        if not isinstance(value, str):
            return None
        normalized[field] = value.strip()
    if not isinstance(scanner.get("enabled"), bool):
        return None
    normalized["enabled"] = scanner["enabled"]
    timeout = scanner.get("timeout")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        return None
    normalized["timeout"] = float(timeout)
    for field in optional:
        if field not in scanner:
            continue
        value = scanner[field]
        if not isinstance(value, str):
            return None
        normalized[field] = value.strip()
    return normalized


def _scanner_containment_required(scanner: dict[str, Any], *, isolated: bool) -> bool:
    return isolated or not _trusted_builtin_scanner(scanner)


def _scanner_run_one(
    target: Path,
    scanner: dict[str, Any],
    *,
    force: bool = False,
    isolated: bool = False,
) -> dict[str, Any]:
    scanner_id = str(scanner.get("id") or "scanner")
    command = str(scanner.get("command") or "")
    argv, blocker = config_mod._scanner_argv(command)
    output_path = config_mod._scanner_output_path(target, scanner)
    import_path = config_mod._scanner_import_path(target, scanner)
    cwd = config_mod._scanner_cwd(target, scanner)
    started = helpers._now()
    run_id = f"{started.strftime('%Y%m%d-%H%M%S')}-{helpers._slug(scanner_id)}-{uuid4().hex[:6]}"
    run_dir = helpers._scanner_runs_root(target) / run_id
    try:
        authority = _open_scanner_run_directory(target, run_id)
    except OSError as exc:
        completed = helpers._now()
        runs_error = _scanner_runs_directory_failure_message(target, exc)
        return {
            "run_id": run_id,
            "scanner_id": scanner_id,
            "source": scanner.get("source"),
            "status": "failed",
            "path": str(run_dir),
            "target": str(target),
            "cwd": str(cwd),
            "command": command,
            "argv": argv or [],
            "started_at": started.isoformat(),
            "completed_at": completed.isoformat(),
            "duration_seconds": (completed - started).total_seconds(),
            "timeout": scanner.get("timeout"),
            "exit_code": None,
            "timed_out": False,
            "error": runs_error,
            "stdout_summary": "",
            "stderr_summary": runs_error,
            "forced": force,
            "runs_directory_error": True,
        }
    stdout_path = run_dir / "stdout.log"
    stderr_path = run_dir / "stderr.log"
    receipt: dict[str, Any] = {
        "run_id": run_id,
        "scanner_id": scanner_id,
        "source": scanner.get("source"),
        "status": "running",
        "path": str(run_dir),
        "target": str(target),
        "cwd": str(cwd),
        "command": command,
        "argv": argv or [],
        "started_at": started.isoformat(),
        "timeout": scanner.get("timeout"),
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "output_path": str(output_path) if output_path is not None else None,
        "output_before": _scanner_output_snapshot(output_path),
        "import_path": str(import_path) if import_path is not None else None,
        "import_format": scanner.get("import_format", "jsonl") if import_path is not None else None,
        "forced": force,
    }
    containment_required = _scanner_containment_required(scanner, isolated=isolated)
    receipt.update(
        containment_required=containment_required,
        containment_method="pid-namespace" if containment_required else None,
        containment_empty=False,
        descendants_reaped=False,
    )
    _SCANNER_RUN_DIRECTORY_AUTHORITIES[id(receipt)] = authority
    try:
        _write_scanner_run_receipt(receipt)
        if blocker is None and not cwd.is_dir():
            blocker = f"scanner cwd does not exist: {cwd}"
        if blocker is not None:
            completed = helpers._now()
            receipt.update(
                {
                    "status": "failed",
                    "completed_at": completed.isoformat(),
                    "duration_seconds": (completed - started).total_seconds(),
                    "exit_code": None,
                    "timed_out": False,
                    "error": blocker,
                    "stdout_summary": "",
                    "stderr_summary": blocker,
                    "output_after": _scanner_output_snapshot(output_path),
                }
            )
            _write_scanner_run_file(authority, "stdout.log", b"")
            _write_scanner_run_file(authority, "stderr.log", (blocker + "\n").encode("utf-8"))
            _write_scanner_run_receipt(receipt)
            return receipt
        assert argv is not None
        _prebind_child_visible_directories(target)
        with _scanner_child_environment_sandbox(target) as child_env:
            timeout_seconds = float(scanner.get("timeout") or 300)
            # Mark the child as inside-a-run so a self-importing scanner takes
            # only the per-write writer lock (which it opens itself) instead of
            # waiting on this launcher's run lock. The marker carries no
            # capability: forging it yields writer-lock-only behavior and
            # stripping it makes the child wait like an outsider, so exclusion
            # holds either way, and no descriptor of ours is ever inherited.
            child_env[inbox_lock.SCANNER_RUN_ENV] = run_id
            containment_empty = False
            if containment_required:
                from .. import scanner_isolation

                result, containment_empty = scanner_isolation.run_contained(
                    argv, timeout=timeout_seconds, env=child_env, cwd=cwd, sandbox=Path(child_env["HOME"])
                )
            else:
                result = proc_mod.run(
                    argv,
                    timeout=timeout_seconds,
                    env=child_env,
                    cwd=cwd,
                    supervise_group=True,
                    group_drain_seconds=proc_mod.GROUP_DRAIN_SECONDS,
                )
        stdout = result.stdout
        stderr = result.stderr
        _write_scanner_run_file(authority, "stdout.log", stdout.encode("utf-8"))
        _write_scanner_run_file(authority, "stderr.log", stderr.encode("utf-8"))
        completed = helpers._now()
        timed_out = not result.output_limit_exceeded and (
            result.timed_out if containment_required else result.code == 124
        )
        error = None
        if result.output_limit_exceeded:
            error = (
                f"scanner output exceeded {proc_mod.MAX_CAPTURE_BYTES} byte capture limit; "
                "scanner process group terminated"
            )
        elif timed_out:
            error = f"scanner timed out after {scanner.get('timeout')} seconds"
        elif result.incomplete_process_group:
            error = scanner_errors.group_incomplete_error()
        elif containment_required and not containment_empty:
            detail = _scanner_run_summary(stderr)
            error = (
                f"scanner process containment could not be verified: {detail}"
                if detail
                else ("scanner process containment could not be verified")
            )
        elif containment_required and result.code != 0:
            error = _scanner_run_summary(stderr) or f"scanner exited with code {result.code}"
        receipt.update(
            {
                "status": "completed" if (result.code == 0 and error is None) else "failed",
                "completed_at": completed.isoformat(),
                "duration_seconds": (completed - started).total_seconds(),
                "exit_code": None if result.output_limit_exceeded else result.code,
                "timed_out": timed_out,
                "output_limit_exceeded": result.output_limit_exceeded,
                "incomplete_process_group": result.incomplete_process_group,
                "process_group_cleanup_reported": not containment_required and result.descendants_reaped,
                "containment_empty": containment_empty,
                "descendants_reaped": containment_empty,
                "error": error,
                "stdout_summary": _scanner_run_summary(stdout),
                "stderr_summary": _scanner_run_summary(stderr),
                "output_after": _scanner_output_snapshot(output_path),
            }
        )
        _write_scanner_run_receipt(receipt)
        return receipt
    except BaseException as exc:
        # Finalize the persisted receipt so a cleanup or supervision failure
        # can never leave it "running" and block every later run.
        completed = helpers._now()
        error = f"scanner run aborted before completion: {type(exc).__name__}: {exc}"
        receipt.update(
            {
                "status": "failed",
                "completed_at": completed.isoformat(),
                "duration_seconds": (completed - started).total_seconds(),
                "exit_code": None,
                "timed_out": False,
                "error": error,
                "stdout_summary": "",
                "stderr_summary": error,
                "output_after": _scanner_output_snapshot(output_path),
            }
        )
        try:
            _write_scanner_run_receipt(receipt)
        except Exception:
            # Best effort only: the original failure must keep propagating.
            pass
        # The payload finally only releases runs that reached `runs.append`.
        # Release here so a failure after install cannot retain the descriptors.
        _release_scanner_run_directory_authority(receipt)
        raise
