#!/usr/bin/env python3
"""Parallel DAG runner with content-hashed input-closure caching for verify-focused.

Executes check nodes in topological order with bounded concurrency, per-node
timeouts, POSIX process-group cancellation, deterministic output replay in
declared order, and structured per-node pass/fail/error/timeout/skipped
reporting.

Cache safety: every cache key hashes the node command, environment fingerprint,
and the SHA-256 content digest of every file in the node's declared input
closure (never relying on mtime alone). Only passing runs (exit code 0) are
cached, and writes are atomic. Corrupt or mismatched entries are ignored and
recomputed.
"""

from __future__ import annotations

import argparse
import base64
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CACHE_SCHEMA_VERSION = "verify-dag-cache-v1"
DEFAULT_CACHE_REL = Path(".brigade") / "verify-dag-cache"
DEFAULT_EXCLUDE_DIRS: tuple[str, ...] = (
    ".git",
    ".brigade",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
    ".ruff_cache",
    ".mypy_cache",
    ".pytest_cache",
    "build",
    "dist",
    "engines",
)


@dataclass(frozen=True)
class CheckNode:
    """One executable check node in a verification DAG."""

    node_id: str
    label: str
    command: tuple[str, ...]
    deps: tuple[str, ...] = ()
    input_paths: tuple[str, ...] = ()
    exclude_dirs: tuple[str, ...] = DEFAULT_EXCLUDE_DIRS
    cacheable: bool = True
    timeout_s: float | None = None
    env: Mapping[str, str] | None = None
    extra_fingerprint: Callable[[Path], str] | None = None


@dataclass
class NodeResult:
    """Execution outcome for one DAG node."""

    node_id: str
    label: str
    status: str  # pass | fail | error | timeout | skipped | cancelled
    exit_code: int | None
    duration_s: float
    cached: bool = False
    cache_key: str | None = None
    output: bytes = b""
    dependencies: tuple[str, ...] = ()
    skipped_due_to: tuple[str, ...] = ()
    error: str | None = None

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "status": self.status,
            "exit_code": self.exit_code,
            "duration_s": round(self.duration_s, 6),
            "cached": self.cached,
            "cache_key": self.cache_key,
            "output_bytes": len(self.output),
            "dependencies": list(self.dependencies),
            "skipped_due_to": list(self.skipped_due_to),
            "error": self.error,
        }


@dataclass
class DagReport:
    """Aggregate report for a DAG execution."""

    status: str  # pass | fail | cancelled
    exit_code: int
    duration_s: float
    cache_enabled: bool
    nodes: list[NodeResult] = field(default_factory=list)
    schema_version: int = 1

    @property
    def cache_hits(self) -> int:
        return sum(1 for node in self.nodes if node.cached)

    @property
    def cache_misses(self) -> int:
        return sum(1 for node in self.nodes if not node.cached and node.status not in ("skipped", "cancelled"))

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "exit_code": self.exit_code,
            "duration_s": round(self.duration_s, 6),
            "cache_enabled": self.cache_enabled,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "nodes": [node.to_json_dict() for node in self.nodes],
        }


class FileHashMemo:
    """Per-run SHA-256 memo so overlapping node closures hash each file once."""

    def __init__(self, repo_root: Path) -> None:
        self._root = repo_root
        self._hashes: dict[str, str] = {}
        self._tree_cache: dict[tuple[str, tuple[str, ...]], list[str]] = {}
        self._lock = threading.Lock()

    def hash_relpath(self, rel: str) -> str:
        with self._lock:
            cached = self._hashes.get(rel)
        if cached is not None:
            return cached
        full = self._root / rel
        digest = _hash_path_content(full)
        with self._lock:
            self._hashes[rel] = digest
        return digest

    def expand_spec(self, spec: str, exclude_dirs: tuple[str, ...]) -> list[str]:
        key = (spec, exclude_dirs)
        with self._lock:
            cached = self._tree_cache.get(key)
            if cached is not None:
                return cached
            matched = _expand_input_spec(self._root, spec, exclude_dirs)
            self._tree_cache[key] = matched
            return matched


def _hash_path_content(path: Path) -> str:
    try:
        if path.is_symlink():
            target = os.readlink(path)
            return "symlink:" + hashlib.sha256(target.encode("utf-8", errors="surrogateescape")).hexdigest()
        if not path.exists():
            return "missing"
        if path.is_dir():
            return "dir"
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
        return "file:" + hasher.hexdigest()
    except OSError as exc:
        return f"error:{type(exc).__name__}"


def _expand_input_spec(repo_root: Path, spec: str, exclude_dirs: tuple[str, ...]) -> list[str]:
    """Expand a repo-relative path, directory, or glob pattern to sorted relative paths."""
    excluded = set(exclude_dirs)
    if spec == "**/*.py" or spec == "**/*.pyi":
        suffix = spec[3:]
        found: list[str] = []
        for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in excluded)
            base = Path(dirpath)
            for name in filenames:
                if name.endswith(suffix):
                    rel = (base / name).relative_to(repo_root).as_posix()
                    found.append(rel)
        found.sort()
        return found

    if any(ch in spec for ch in ("*", "?", "[")):
        matches: list[str] = []
        for path in repo_root.glob(spec):
            try:
                rel_parts = path.relative_to(repo_root).parts
            except ValueError:
                continue
            if any(part in excluded for part in rel_parts[:-1]):
                continue
            if path.is_file() or path.is_symlink():
                matches.append(path.relative_to(repo_root).as_posix())
        matches.sort()
        return matches

    target = repo_root / spec
    if target.is_dir() and not target.is_symlink():
        found = []
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in excluded)
            base = Path(dirpath)
            for name in filenames:
                found.append((base / name).relative_to(repo_root).as_posix())
        found.sort()
        return found

    return [spec]


def compute_env_fingerprint(tool_dir: Path | None = None) -> str:
    """Deterministic fingerprint of the active Python/tool environment."""
    hasher = hashlib.sha256()
    hasher.update(f"platform={sys.platform}\n".encode())
    hasher.update(f"python_version={sys.version}\n".encode())
    hasher.update(f"executable={sys.executable}\n".encode())
    for var in ("PY", "PYTHONPATH", "MYPYPATH", "BRIGADE_SHIPPED_HISTORY_BASE_REF"):
        hasher.update(f"env:{var}={os.environ.get(var, '')}\n".encode())
    if tool_dir is not None:
        hasher.update(f"tool_dir={tool_dir.resolve()}\n".encode())
    return hasher.hexdigest()


def _executable_fingerprint(executable: str, repo_root: Path) -> str:
    path = Path(executable)
    if not path.is_absolute():
        candidate = repo_root / path
        if candidate.exists():
            path = candidate
    try:
        resolved = path.resolve()
        stat = resolved.stat()
        # Hash small scripts in full; for large compiled binaries (e.g. ruff),
        # combine resolved path, size, mtime_ns, and the first/last 64 KiB.
        hasher = hashlib.sha256()
        hasher.update(f"{resolved}:{stat.st_size}:{stat.st_mtime_ns}".encode())
        with resolved.open("rb") as handle:
            if stat.st_size <= 256 * 1024:
                hasher.update(handle.read())
            else:
                hasher.update(handle.read(65536))
                handle.seek(max(0, stat.st_size - 65536))
                hasher.update(handle.read(65536))
        return hasher.hexdigest()
    except OSError:
        return f"unresolved:{executable}"


def compute_node_cache_key(
    node: CheckNode,
    repo_root: Path,
    memo: FileHashMemo,
    env_fingerprint: str,
) -> str:
    """Compute a content-addressed SHA-256 cache key for a node."""
    hasher = hashlib.sha256()
    hasher.update(f"schema={CACHE_SCHEMA_VERSION}\n".encode())
    hasher.update(f"node_id={node.node_id}\n".encode())
    hasher.update(f"command={json.dumps(list(node.command))}\n".encode())
    if node.command:
        hasher.update(f"exe={_executable_fingerprint(node.command[0], repo_root)}\n".encode())
    hasher.update(f"env={env_fingerprint}\n".encode())
    if node.env:
        hasher.update(f"node_env={json.dumps(dict(sorted(node.env.items())))}\n".encode())
    if node.extra_fingerprint is not None:
        hasher.update(f"extra={node.extra_fingerprint(repo_root)}\n".encode())

    seen_paths: set[str] = set()
    ordered_paths: list[str] = []
    for spec in node.input_paths:
        for rel in memo.expand_spec(spec, node.exclude_dirs):
            if rel not in seen_paths:
                seen_paths.add(rel)
                ordered_paths.append(rel)
    ordered_paths.sort()
    for rel in ordered_paths:
        digest = memo.hash_relpath(rel)
        hasher.update(f"path={rel}\0{digest}\n".encode())
    return hasher.hexdigest()


def _cache_file_path(cache_dir: Path, node_id: str, cache_key: str) -> Path:
    safe_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in node_id)
    return cache_dir / f"{safe_id}-{cache_key[:24]}.json"


def read_cache_entry(cache_dir: Path, node_id: str, cache_key: str) -> bytes | None:
    """Return cached stdout/stderr bytes on exact key match, or None on miss/corruption."""
    path = _cache_file_path(cache_dir, node_id, cache_key)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("schema_version") != CACHE_SCHEMA_VERSION:
        return None
    if payload.get("node_id") != node_id or payload.get("cache_key") != cache_key:
        return None
    if payload.get("exit_code") != 0:
        return None
    encoded = payload.get("output_b64")
    if not isinstance(encoded, str):
        return None
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except ValueError:
        return None


def write_cache_entry(cache_dir: Path, node_id: str, cache_key: str, output: bytes) -> None:
    """Atomically store a passing node result in the local cache."""
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        target = _cache_file_path(cache_dir, node_id, cache_key)
        payload = {
            "schema_version": CACHE_SCHEMA_VERSION,
            "node_id": node_id,
            "cache_key": cache_key,
            "exit_code": 0,
            "output_b64": base64.b64encode(output).decode("ascii"),
            "stored_at_unix": int(time.time()),
        }
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-dag-", dir=str(cache_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            os.replace(tmp_name, target)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError:
        # Cache writes are best-effort; never fail a passing check on cache I/O.
        pass


def validate_dag(nodes: Sequence[CheckNode]) -> list[str]:
    """Validate node ids, dependency references, and acyclicity.

    Returns node_ids in a deterministic topological order (breaking ties by
    declared index). Raises ValueError on duplicate ids, missing dependencies,
    or dependency cycles.
    """
    index_by_id: dict[str, int] = {}
    for index, node in enumerate(nodes):
        if not node.node_id:
            raise ValueError(f"node at index {index} has an empty node_id")
        if node.node_id in index_by_id:
            raise ValueError(f"duplicate node_id: {node.node_id!r}")
        index_by_id[node.node_id] = index

    in_degree: dict[str, int] = {node.node_id: 0 for node in nodes}
    dependents: dict[str, list[str]] = {node.node_id: [] for node in nodes}
    for node in nodes:
        seen_deps: set[str] = set()
        for dep in node.deps:
            if dep not in index_by_id:
                raise ValueError(f"node {node.node_id!r} depends on unknown node {dep!r}")
            if dep == node.node_id:
                raise ValueError(f"dependency cycle involving {node.node_id!r}")
            if dep in seen_deps:
                continue
            seen_deps.add(dep)
            dependents[dep].append(node.node_id)
            in_degree[node.node_id] += 1

    ready = deque(sorted((nid for nid, deg in in_degree.items() if deg == 0), key=index_by_id.__getitem__))
    order: list[str] = []
    while ready:
        current = ready.popleft()
        order.append(current)
        newly_ready: list[str] = []
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                newly_ready.append(nxt)
        if newly_ready:
            merged = sorted([*ready, *newly_ready], key=index_by_id.__getitem__)
            ready = deque(merged)

    if len(order) != len(nodes):
        cycle_nodes = sorted((nid for nid, deg in in_degree.items() if deg > 0), key=index_by_id.__getitem__)
        raise ValueError(f"dependency cycle detected involving: {', '.join(cycle_nodes)}")
    return order


def stop_process_group(process: subprocess.Popen[bytes], *, kill: bool = False) -> None:
    try:
        if os.name == "posix":
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL if kill else signal.SIGTERM)
        elif process.poll() is None:
            if kill:
                process.kill()
            else:
                process.terminate()
    except ProcessLookupError:
        pass


def _exit_code(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode


def _git_shipped_history_fingerprint(repo_root: Path) -> str:
    """Capture git refs/tags consulted by scripts/shipped_file_history.py --check."""
    base_ref = os.environ.get("BRIGADE_SHIPPED_HISTORY_BASE_REF", "origin/main")
    parts: list[str] = [f"base_ref={base_ref}"]
    for args in (
        ["git", "rev-parse", "--verify", "--quiet", base_ref],
        ["git", "tag", "--list", "v*"],
    ):
        try:
            proc = subprocess.run(args, cwd=repo_root, capture_output=True, text=True, check=False, timeout=10)
            parts.append(f"{proc.returncode}:{proc.stdout.strip()}")
        except (OSError, subprocess.SubprocessError):
            parts.append("git-unavailable")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def default_static_dag_nodes(
    repo_root: Path = REPO_ROOT,
    tool_dir: Path | None = None,
) -> list[CheckNode]:
    """Build the default verify-focused static-check DAG nodes."""
    resolved_tools = tool_dir if tool_dir is not None else Path(os.environ.get("PY", ".venv/bin"))
    ruff_cache = repo_root / ".ruff_cache" / "verify-focused"
    python = str(resolved_tools / "python")
    py_tree_inputs = (
        "pyproject.toml",
        "**/pyproject.toml",
        "ruff.toml",
        ".ruff.toml",
        "**/ruff.toml",
        "**/.ruff.toml",
        ".gitignore",
        "**/.gitignore",
        ".ignore",
        "**/.ignore",
        "**/*.py",
        "**/*.pyi",
    )
    brigade_pkg_inputs = ("pyproject.toml", "src/brigade")
    return [
        CheckNode(
            node_id="ruff_check",
            label="ruff check .",
            command=(str(resolved_tools / "ruff"), "check", ".", "--cache-dir", str(ruff_cache / "check")),
            input_paths=py_tree_inputs,
        ),
        CheckNode(
            node_id="ruff_format",
            label="ruff format --check .",
            command=(str(resolved_tools / "ruff"), "format", "--check", ".", "--cache-dir", str(ruff_cache / "format")),
            input_paths=py_tree_inputs,
        ),
        CheckNode(
            node_id="mypy",
            label="mypy",
            command=(str(resolved_tools / "mypy"),),
            input_paths=brigade_pkg_inputs,
        ),
        CheckNode(
            node_id="version_sync",
            label="version_sync.py --check",
            command=(python, "scripts/version_sync.py", "--check"),
            input_paths=(
                "scripts/version_sync.py",
                "pyproject.toml",
                "src/brigade/__init__.py",
                "src/brigade/templates/**/*.json",
                "mcp-registry/*/server.json",
                "docs/assets/quickstart.cast",
                "docs/assets/quickstart.svg",
                "plugins/brigade/.claude-plugin/plugin.json",
                "plugins/brigade/.codex-plugin/plugin.json",
                "plugins/brigade/.mcp.json",
                "plugins/brigade/codex.mcp.json",
            ),
        ),
        CheckNode(
            node_id="managed_snapshot",
            label="managed_snapshot.py --check",
            command=(python, "scripts/managed_snapshot.py", "--check"),
            input_paths=(
                "scripts/managed_snapshot.py",
                "src/brigade",
            ),
        ),
        CheckNode(
            node_id="template_profile_snapshot",
            label="template_profile_snapshot.py --check",
            command=(python, "scripts/template_profile_snapshot.py", "--check"),
            input_paths=(
                "scripts/template_profile_snapshot.py",
                "src/brigade",
            ),
        ),
        CheckNode(
            node_id="shipped_file_history",
            label="shipped_file_history.py --check",
            command=(python, "scripts/shipped_file_history.py", "--check"),
            input_paths=(
                "scripts/shipped_file_history.py",
                "src/brigade",
            ),
            extra_fingerprint=_git_shipped_history_fingerprint,
        ),
        CheckNode(
            node_id="module_size_ratchet",
            label="pytest tests/test_module_size_ratchet.py",
            command=(str(resolved_tools / "pytest"), "-q", "tests/test_module_size_ratchet.py"),
            input_paths=(
                "pyproject.toml",
                "tests/test_module_size_ratchet.py",
                "tests/conftest.py",
                "src/brigade",
            ),
        ),
    ]


def run_dag(
    nodes: Sequence[CheckNode],
    *,
    repo_root: Path = REPO_ROOT,
    cache_dir: Path | None = None,
    use_cache: bool = True,
    max_workers: int | None = None,
    default_timeout_s: float | None = None,
    fail_fast: bool = False,
    env_fingerprint: str | None = None,
    replay_output: bool = True,
    install_signal_handlers: bool = True,
) -> DagReport:
    """Execute a validated DAG of CheckNodes and return a structured DagReport."""
    start_total = time.perf_counter()
    validate_dag(nodes)

    if not nodes:
        return DagReport(status="pass", exit_code=0, duration_s=0.0, cache_enabled=use_cache, nodes=[])

    node_by_id = {node.node_id: node for node in nodes}
    declared_order = [node.node_id for node in nodes]
    resolved_cache_dir = cache_dir if cache_dir is not None else (repo_root / DEFAULT_CACHE_REL)
    resolved_env_fp = env_fingerprint if env_fingerprint is not None else compute_env_fingerprint()
    memo = FileHashMemo(repo_root)

    worker_limit = max_workers if max_workers is not None else len(nodes)
    if worker_limit < 1:
        raise ValueError("max_workers must be >= 1")
    if default_timeout_s is not None and default_timeout_s <= 0:
        raise ValueError("default_timeout_s must be > 0")

    results: dict[str, NodeResult] = {}
    in_flight: set[str] = set()
    active_procs: set[subprocess.Popen[bytes]] = set()
    state_lock = threading.Lock()
    state_cv = threading.Condition(state_lock)
    cancel_event = threading.Event()
    cancelled_signum: list[int] = []
    threads: list[threading.Thread] = []

    is_main_thread = threading.current_thread() is threading.main_thread()
    hook_signals = install_signal_handlers and is_main_thread
    prev_int: Any = None
    prev_term: Any = None

    def _on_signal(signum: int, _frame: Any) -> None:
        # Never acquire state_lock/state_cv here: the signal may interrupt the
        # main thread while it already holds state_lock, which would deadlock.
        # Setting cancel_event is safe; the scheduler loop and worker threads
        # wake within <= 50ms and stop all active process groups.
        if not cancelled_signum:
            cancelled_signum.append(signum)
        cancel_event.set()

    if hook_signals:
        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGTERM, _on_signal)

    def _run_one(node: CheckNode, work_dir: Path) -> None:
        t0 = time.perf_counter()
        cache_key: str | None = None
        if use_cache and node.cacheable:
            cache_key = compute_node_cache_key(node, repo_root, memo, resolved_env_fp)
            cached_bytes = read_cache_entry(resolved_cache_dir, node.node_id, cache_key)
            if cached_bytes is not None:
                res = NodeResult(
                    node_id=node.node_id,
                    label=node.label,
                    status="pass",
                    exit_code=0,
                    duration_s=time.perf_counter() - t0,
                    cached=True,
                    cache_key=cache_key,
                    output=cached_bytes,
                    dependencies=node.deps,
                )
                with state_cv:
                    results[node.node_id] = res
                    in_flight.discard(node.node_id)
                    state_cv.notify_all()
                return

        if cancel_event.is_set():
            res = NodeResult(
                node_id=node.node_id,
                label=node.label,
                status="cancelled",
                exit_code=128 + cancelled_signum[0] if cancelled_signum else 130,
                duration_s=time.perf_counter() - t0,
                cached=False,
                cache_key=cache_key,
                dependencies=node.deps,
                error="cancelled before start",
            )
            with state_cv:
                results[node.node_id] = res
                in_flight.discard(node.node_id)
                state_cv.notify_all()
            return

        log_path = work_dir / f"node-{node.node_id}.log"
        timeout_s = node.timeout_s if node.timeout_s is not None else default_timeout_s
        proc_env = None if node.env is None else dict(os.environ, **node.env)
        proc: subprocess.Popen[bytes] | None = None
        try:
            with state_lock:
                if cancel_event.is_set():
                    res = NodeResult(
                        node_id=node.node_id,
                        label=node.label,
                        status="cancelled",
                        exit_code=128 + cancelled_signum[0] if cancelled_signum else 130,
                        duration_s=time.perf_counter() - t0,
                        cached=False,
                        cache_key=cache_key,
                        dependencies=node.deps,
                        error="cancelled before spawn",
                    )
                    results[node.node_id] = res
                    in_flight.discard(node.node_id)
                    state_cv.notify_all()
                    return
                with log_path.open("w+b") as log:
                    proc = subprocess.Popen(
                        list(node.command),
                        cwd=repo_root,
                        env=proc_env,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL,
                        start_new_session=(os.name == "posix"),
                    )
                active_procs.add(proc)
        except OSError as exc:
            err_msg = f"{node.command[0]}: {exc}" if node.command else str(exc)
            res = NodeResult(
                node_id=node.node_id,
                label=node.label,
                status="error",
                exit_code=127,
                duration_s=time.perf_counter() - t0,
                cached=False,
                cache_key=cache_key,
                output=(err_msg + "\n").encode("utf-8", errors="replace"),
                dependencies=node.deps,
                error=err_msg,
            )
            with state_cv:
                results[node.node_id] = res
                in_flight.discard(node.node_id)
                if fail_fast:
                    cancel_event.set()
                state_cv.notify_all()
            return

        assert proc is not None
        deadline = None if timeout_s is None else (time.perf_counter() + timeout_s)
        timed_out = False
        was_cancelled = False
        returncode: int | None = None

        while True:
            if cancel_event.is_set():
                was_cancelled = True
                stop_process_group(proc)
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    stop_process_group(proc, kill=True)
                    proc.wait()
                break
            now = time.perf_counter()
            if deadline is not None and now >= deadline:
                timed_out = True
                stop_process_group(proc)
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    stop_process_group(proc, kill=True)
                    proc.wait()
                break
            slice_timeout = 0.05 if deadline is None else min(0.05, max(0.005, deadline - now))
            try:
                returncode = proc.wait(timeout=slice_timeout)
                if cancel_event.is_set() and returncode != 0:
                    was_cancelled = True
                break
            except subprocess.TimeoutExpired:
                continue

        with state_lock:
            active_procs.discard(proc)

        output = log_path.read_bytes() if log_path.exists() else b""
        elapsed = time.perf_counter() - t0
        if was_cancelled:
            res = NodeResult(
                node_id=node.node_id,
                label=node.label,
                status="cancelled",
                exit_code=128 + cancelled_signum[0] if cancelled_signum else 130,
                duration_s=elapsed,
                cached=False,
                cache_key=cache_key,
                output=output,
                dependencies=node.deps,
                error="cancelled",
            )
        elif timed_out:
            msg = f"timed out after {timeout_s:.2f}s" if timeout_s is not None else "timed out"
            res = NodeResult(
                node_id=node.node_id,
                label=node.label,
                status="timeout",
                exit_code=124,
                duration_s=elapsed,
                cached=False,
                cache_key=cache_key,
                output=output + f"\n{msg}\n".encode("utf-8"),
                dependencies=node.deps,
                error=msg,
            )
        else:
            assert returncode is not None
            code = _exit_code(returncode)
            status = "pass" if code == 0 else "fail"
            if status == "pass" and use_cache and node.cacheable and cache_key is not None:
                # Re-verify the input closure after execution so an edit made
                # between pre-run hashing and completion cannot poison the cache
                # under the pre-edit key.
                post_key = compute_node_cache_key(node, repo_root, FileHashMemo(repo_root), resolved_env_fp)
                if post_key == cache_key:
                    write_cache_entry(resolved_cache_dir, node.node_id, cache_key, output)
            res = NodeResult(
                node_id=node.node_id,
                label=node.label,
                status=status,
                exit_code=code,
                duration_s=elapsed,
                cached=False,
                cache_key=cache_key,
                output=output,
                dependencies=node.deps,
                error=None if code == 0 else f"exited with code {code}",
            )

        with state_cv:
            results[node.node_id] = res
            in_flight.discard(node.node_id)
            if fail_fast and res.status not in ("pass",):
                cancel_event.set()
                for active in list(active_procs):
                    stop_process_group(active)
            state_cv.notify_all()

    try:
        with tempfile.TemporaryDirectory(prefix="brigade-verify-dag-") as directory:
            work_dir = Path(directory)
            with state_cv:
                while len(results) < len(nodes):
                    progressed = False
                    for nid in declared_order:
                        if nid in results or nid in in_flight:
                            continue
                        node = node_by_id[nid]
                        if cancel_event.is_set():
                            results[nid] = NodeResult(
                                node_id=nid,
                                label=node.label,
                                status="cancelled",
                                exit_code=128 + cancelled_signum[0] if cancelled_signum else 130,
                                duration_s=0.0,
                                cached=False,
                                dependencies=node.deps,
                                error="cancelled",
                            )
                            progressed = True
                            continue
                        failed_deps = tuple(
                            dep for dep in node.deps if dep in results and results[dep].status != "pass"
                        )
                        if failed_deps:
                            results[nid] = NodeResult(
                                node_id=nid,
                                label=node.label,
                                status="skipped",
                                exit_code=None,
                                duration_s=0.0,
                                cached=False,
                                dependencies=node.deps,
                                skipped_due_to=failed_deps,
                                error=f"skipped due to failed dependencies: {', '.join(failed_deps)}",
                            )
                            progressed = True
                            continue
                        if all(dep in results and results[dep].status == "pass" for dep in node.deps):
                            if len(in_flight) < worker_limit:
                                in_flight.add(nid)
                                thread = threading.Thread(target=_run_one, args=(node, work_dir), daemon=True)
                                threads.append(thread)
                                thread.start()
                                progressed = True
                    if len(results) >= len(nodes):
                        break
                    if not progressed:
                        state_cv.wait(timeout=0.05)

            for thread in threads:
                thread.join()
    finally:
        if hook_signals:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        with state_lock:
            remaining = list(active_procs)
        for proc in remaining:
            stop_process_group(proc)
        for proc in remaining:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                stop_process_group(proc, kill=True)
                proc.wait()
        if hook_signals:
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)

    ordered_results = [results[nid] for nid in declared_order]
    if replay_output and not cancelled_signum:
        for res in ordered_results:
            tag = " [cached]" if res.cached else (f" [{res.status}]" if res.status != "pass" else "")
            print(f"\n==> {res.label}{tag}", flush=True)
            if res.output:
                sys.stdout.buffer.write(res.output)
                if not res.output.endswith(b"\n"):
                    sys.stdout.buffer.write(b"\n")
                sys.stdout.buffer.flush()
            elif res.status == "skipped" and res.error:
                print(res.error, flush=True)

    total_duration = time.perf_counter() - start_total
    if cancelled_signum:
        return DagReport(
            status="cancelled",
            exit_code=128 + cancelled_signum[0],
            duration_s=total_duration,
            cache_enabled=use_cache,
            nodes=ordered_results,
        )

    overall_exit = 0
    # Prefer actual check failures/errors/timeouts over nodes cancelled by fail-fast
    # or skipped due to upstream failures.
    for res in ordered_results:
        if res.status in ("fail", "error", "timeout"):
            overall_exit = res.exit_code if (res.exit_code is not None and res.exit_code != 0) else 1
            break
    if overall_exit == 0:
        for res in ordered_results:
            if res.status != "pass":
                overall_exit = res.exit_code if (res.exit_code is not None and res.exit_code != 0) else 1
                break

    return DagReport(
        status="pass" if overall_exit == 0 else "fail",
        exit_code=overall_exit,
        duration_s=total_duration,
        cache_enabled=use_cache,
        nodes=ordered_results,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run verify-focused static checks as a cached parallel DAG.")
    parser.add_argument("--no-cache", action="store_true", help="Disable local input-closure cache reads and writes.")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Override the local DAG cache directory.")
    parser.add_argument("--jobs", type=int, default=None, help="Maximum concurrent check nodes.")
    parser.add_argument("--timeout", type=float, default=None, help="Per-node timeout in seconds.")
    parser.add_argument("--fail-fast", action="store_true", help="Cancel running checks after the first failure.")
    parser.add_argument("--report-json", type=Path, default=None, help="Write per-node JSON report to PATH.")
    parser.add_argument("--quiet", action="store_true", help="Suppress replayed check output.")
    args = parser.parse_args(argv)

    nodes = default_static_dag_nodes(REPO_ROOT)
    report = run_dag(
        nodes,
        repo_root=REPO_ROOT,
        cache_dir=args.cache_dir,
        use_cache=not args.no_cache,
        max_workers=args.jobs,
        default_timeout_s=args.timeout,
        fail_fast=args.fail_fast,
        replay_output=not args.quiet,
    )
    if args.report_json is not None:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(report.to_json_dict(), indent=2) + "\n", encoding="utf-8")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
