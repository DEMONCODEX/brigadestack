"""`brigade fleet serve --engine rust`: the Rust hub in front of the Python hub (S10).

`--engine auto` (the default) selects this engine only on Linux, when a
verified `brigade-hub` is installed or `BRIGADE_HUB_BINARY` names one, and
otherwise serves with the Python hub. `--engine python` always forces the
Python hub, so it is the instant rollback.

`brigade-hub` takes the port, starts the Python hub as its managed loopback
upstream and keeps every flag `fleet serve` already has. This module:

1. classifies the database schema without schema or row writes. Fresh,
   current-v51, and supported pre-v51 legacy databases are all delegated to
   `brigade-hub`, whose Rust schema owner creates, migrates, validates, or
   applies same-version additive repairs; a newer or invalid `user_version`
   stops startup before anything binds. The managed Python upstream verifies
   the Rust schema handoff read-only and refuses to start if Rust did not
   produce a valid current v51 WAL database;
2. finds the `brigade-hub` binary that `brigade setup --component brigade-hub`
   installed (or one named with `--hub-binary` and `--hub-sha256`) and checks
   its SHA-256 against the recorded checksum before running it;
3. starts `brigade-hub` as its only child, forwards SIGTERM and SIGINT, and
   writes the listening and clean-exit lines the Python hub writes;
4. runs a health watchdog: after `failures` consecutive failed `/health`
   checks, or as many checks that find only loopback in the network namespace
   when that watch is on, it stops `brigade-hub` and exits non-zero so the
   service manager restarts the unit.

If `brigade-hub` exits for any reason, this process exits with its status, so
the service manager sees a crash as a crash. Rollback to the Python engine is
`--engine python`: both engines serve the same database file.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import socket as socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import brigade

from .fleet_host_resolver import resolve_host as resolve_host
from .fleet_host_resolver import resolve_with_deadline

COMPONENT = "brigade-hub"
ENGINE_LOG = "brigade fleet hub engine:"
STARTED = "brigade fleet hub listening on"
STOPPED = "brigade fleet hub stopped cleanly"
POLL_SECONDS = 0.25
# Watchdog defaults. Each can be overridden through the environment.
WATCHDOG_INTERVAL = 10.0
WATCHDOG_FAILURES = 3
STARTUP_SECONDS = 120.0
# After the watchdog's SIGTERM: brigade-hub's 25 s drain plus 10 s for the
# Python upstream's own shutdown, then SIGKILL.
STOP_GRACE = 40.0
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class EngineError(Exception):
    """A refusal before `brigade-hub` starts."""


@dataclass(frozen=True)
class Binary:
    path: Path
    sha256: str
    source: str


def resolve_binary(
    hub_binary: Path | None,
    hub_sha256: str | None,
    *,
    hub_sha256_file: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Binary:
    """The `brigade-hub` to run and the checksum it must match.

    A container image records the checksum of the binary it built in a file,
    which `--hub-sha256-file` names. With no binary flag, `BRIGADE_HUB_BINARY`
    names one, and its checksum comes from `--hub-sha256`, `--hub-sha256-file`,
    or the `<binary>.sha256` file the pre-release layout keeps beside it.
    """
    if hub_sha256 is not None and hub_sha256_file is not None:
        raise EngineError("--hub-sha256 and --hub-sha256-file cannot be used together")
    environ = os.environ if env is None else env
    source = "--hub-binary"
    if hub_binary is None:
        named = environ.get("BRIGADE_HUB_BINARY")
        if named:
            hub_binary = Path(named).expanduser()
            source = "BRIGADE_HUB_BINARY"
            if hub_sha256 is None and hub_sha256_file is None:
                sidecar = hub_binary.with_name(f"{hub_binary.name}.sha256")
                if sidecar.is_file():
                    hub_sha256_file = sidecar
    if hub_sha256_file is not None:
        try:
            hub_sha256 = Path(hub_sha256_file).read_text(encoding="ascii").split()[0]
        except (OSError, UnicodeDecodeError, IndexError) as exc:
            raise EngineError(f"cannot read a SHA-256 from {hub_sha256_file}") from exc
    if (hub_binary is None) != (hub_sha256 is None):
        raise EngineError("--hub-binary needs --hub-sha256 or --hub-sha256-file, and they need --hub-binary")
    if hub_binary is not None and hub_sha256 is not None:
        digest = hub_sha256.strip().lower()
        if not _SHA256.fullmatch(digest):
            raise EngineError("--hub-sha256 must be 64 hexadecimal characters")
        return Binary(Path(hub_binary).expanduser().absolute(), digest, source)
    from . import component_install, component_paths, component_state

    roots = component_install.resolve_roots(env=env)
    state_path = Path(component_paths.installed_state_path(roots.data_root))
    state = component_state.load_installed_state(state_path)
    record = state.components.get(COMPONENT) if state is not None else None
    if state is None or record is None:
        raise EngineError(
            "brigade-hub is not installed; run `brigade setup --component brigade-hub`, "
            "or name a binary with --hub-binary and --hub-sha256"
        )
    if state.brigade_version != brigade.__version__:
        # The Rust hub and its Python upstream ship from one release.
        raise EngineError(
            f"installed brigade-hub is from Brigade {state.brigade_version}, this is {brigade.__version__}; "
            "run `brigade setup --component brigade-hub` again"
        )
    return Binary(Path(record.executable), record.sha256, f"installed state {state_path}")


def open_binary(binary: Binary) -> int:
    """Open the binary once, check it, and return the descriptor to execute.

    The checks and the digest read the descriptor, never the path again, and
    the caller executes that same descriptor, so a file or directory entry
    swapped in after the check never runs. The file must be a regular file,
    not a symlink, owned by root or this user, executable, and writable by
    its owner alone.
    """
    try:
        fd = os.open(binary.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise EngineError(f"brigade-hub binary missing: {binary.path}") from None
    except OSError as exc:
        raise EngineError(f"cannot open brigade-hub binary {binary.path}: {exc.strerror}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise EngineError(f"brigade-hub binary is not a regular file: {binary.path}")
        if info.st_uid not in (0, os.geteuid()):
            raise EngineError(f"brigade-hub binary {binary.path} is owned by uid {info.st_uid}, not root or this user")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise EngineError(f"brigade-hub binary {binary.path} is writable by its group or others")
        if not info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
            raise EngineError(f"brigade-hub binary is not executable: {binary.path}")
        digest = hashlib.sha256()
        for block in iter(lambda: os.read(fd, 1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != binary.sha256:
            raise EngineError(f"brigade-hub binary {binary.path} does not match the checksum from {binary.source}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def select_engine(args: argparse.Namespace, *, environ: Mapping[str, str] | None = None) -> tuple[str, str]:
    """The engine `fleet serve` runs, and the startup line for an automatic choice.

    An explicit `python` or `rust` is returned unchanged with no line. `auto`
    picks `rust` only on Linux, and only when a brigade-hub binary resolves
    (installed state or `BRIGADE_HUB_BINARY`), verifies against its recorded
    SHA-256, and passes `open_binary`; every other case falls back to `python`
    with the reason, so a broken install still serves.
    """
    engine = getattr(args, "engine", "auto")
    if engine != "auto":
        return engine, ""
    environ = os.environ if environ is None else environ
    if not sys.platform.startswith("linux"):
        return "python", f"{ENGINE_LOG} auto chose python: brigade-hub runs on Linux only (this is {sys.platform})"
    try:
        binary = resolve_binary(
            getattr(args, "hub_binary", None),
            getattr(args, "hub_sha256", None),
            hub_sha256_file=getattr(args, "hub_sha256_file", None),
            env=environ,
        )
        os.close(open_binary(binary))
    except (EngineError, ValueError, OSError) as exc:
        # A missing HOME (ValueError from the component roots) or an unreadable
        # binary (OSError) is a broken install like any other: serve on Python.
        return "python", f"{ENGINE_LOG} auto chose python: {exc}"
    return "rust", f"{ENGINE_LOG} auto chose rust: {binary.path} ({binary.source})"


def python_fallback(requested: str, rust_only: Sequence[str]) -> int | None:
    """Settle Rust-only flags when the Python hub is what will run: an exit code or None.

    An explicit `--engine python` with a Rust-only flag is a contradiction and
    returns 2. Under `--engine auto`, choosing Python is the promised outcome of
    a broken Rust install, so `--route-mode` is ignored with a notice and the
    Python hub keeps serving.
    """
    if not rust_only:
        return None
    if requested == "auto" and "--route-mode" in rust_only:
        print(f"{ENGINE_LOG} auto chose python: ignoring --route-mode on the Python fallback", flush=True)
        rust_only = [flag for flag in rust_only if flag != "--route-mode"]
    if not rust_only:
        return None
    print(f"error: {', '.join(rust_only)} requires --engine rust", file=sys.stderr)
    return 2


def hub_argv(
    binary: Path,
    *,
    host: str,
    port: int,
    db_path: Path,
    token_file: Path | None,
    allow_admin_writes: bool,
    require_sealed: bool,
    deck_config_path: Path | None,
    trust_tailscale_identity: bool,
    trust_forwarded_proto: bool,
    route_modes: Sequence[str],
    memory_config: Path | None = None,
) -> list[str]:
    argv = [str(binary), "--host", host, "--port", str(port), "--db", str(db_path)]
    if token_file is not None:
        argv += ["--token-file", str(token_file)]
    if deck_config_path is not None:
        argv += ["--deck-config", str(deck_config_path)]
    if memory_config is not None:
        # brigade-hub stops startup when a file named this way cannot be read
        # or does not validate, and its log names the file it read.
        argv += ["--memory-config", str(memory_config)]
    for flag, enabled in (
        ("--allow-admin-writes", allow_admin_writes),
        ("--require-sealed", require_sealed),
        ("--trust-tailscale-identity", trust_tailscale_identity),
        ("--trust-forwarded-proto", trust_forwarded_proto),
    ):
        if enabled:
            argv.append(flag)
    for mode in route_modes:
        argv += ["--route-mode", mode]
    return argv


_LISTENING = re.compile(rb"^listening on (\S+?)\r?\n?$")


def probe_url(reported: tuple[str, int], resolved: frozenset[str]) -> str | None:
    """The `/health` URL for the address brigade-hub reported, or None to refuse it.

    The probe goes only to loopback or to an address the configured `--host`
    resolved to: a reported loopback or resolved address as reported, and a
    wildcard bind on loopback. Any other reported host refuses the start, so
    the child's output never chooses where the watchdog connects.
    """
    host, port = reported
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if address.is_unspecified:
        target = "::1" if address.version == 6 else "127.0.0.1"
    elif address.is_loopback or address.compressed in resolved:
        target = address.compressed
    else:
        return None
    return f"http://{'[' + target + ']' if address.version == 6 else target}:{port}/health"


def bound_address(line: bytes) -> tuple[str, int] | None:
    """The host and port from brigade-hub's `listening on <address>` line."""
    match = _LISTENING.match(line)
    if match is None:
        return None
    host, _, port = match.group(1).decode("ascii", "replace").rpartition(":")
    if not port.isdigit() or not host:
        return None
    return host.strip("[]"), int(port)


def healthy(url: str) -> bool:
    """One direct `GET /health` to the approved address in `url`.

    A plain connection, never urllib: no proxy from the environment and no
    redirect followed, so only that address answers and only 200 counts.
    """
    parts = urlsplit(url)
    if parts.hostname is None or parts.port is None:
        return False
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=2)
    try:
        connection.request("GET", parts.path or "/health")
        return connection.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def only_loopback(net: Path = Path("/sys/class/net")) -> bool:
    """True when the namespace has no interface but loopback (the holder restarted)."""
    try:
        names = [entry.name for entry in net.iterdir()]
    except OSError:
        return False
    return bool(names) and all(name == "lo" for name in names)


def schema_state(db_path: Path) -> tuple[str, int]:
    """Classify the hub database without writing its schema or rows.

    Returns ``("fresh", 0)``, ``("current", 51)`` or ``("legacy", version)``.
    A newer or invalid (negative) schema version is refused here, before the
    hub binary starts. Opening a WAL database read-write in SQLite may
    checkpoint or create its ``-wal``/``-shm`` sidecars (or recover a hot
    journal), but this classifier never executes schema DDL, seed inserts, or
    changes ``user_version``; fresh creation and current-v51 validation belong
    to the Rust schema owner in brigade-hub.
    """
    from . import fleet_hub

    try:
        info = db_path.lstat()
    except FileNotFoundError:
        return "fresh", 0
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise fleet_hub.FleetHubError("fleet hub database files must be regular files")
    if info.st_size == 0:
        return "fresh", 0
    resolved = db_path.resolve()
    conn = sqlite3.connect(f"{resolved.as_uri()}?mode=rw", uri=True, timeout=10)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if not isinstance(version, int) or version > fleet_hub.SCHEMA_VERSION:
            raise fleet_hub.FleetHubUnsupportedSchema(
                f"fleet hub database {db_path} has schema version {version}; this brigade supports {fleet_hub.SCHEMA_VERSION}"
            )
        if version < 0:
            raise fleet_hub.FleetHubUnsupportedSchema(
                f"fleet hub database {db_path} has invalid schema version {version}"
            )
        if version == fleet_hub.SCHEMA_VERSION:
            return "current", version
        if version != 0:
            return "legacy", version
        objects = conn.execute(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND type IN ('table','index','trigger','view')"
        ).fetchone()[0]
        return ("fresh", 0) if objects == 0 else ("legacy", 0)
    finally:
        conn.close()


def prepare_schema(db_path: Path) -> str:
    """Classify the database and delegate schema readiness to `brigade-hub`.

    Fresh creation, pre-v51 historical migration, and current-v51 validation/
    additive repair are all owned by the Rust schema owner in `brigade-hub`.
    A newer or invalid ``user_version`` is refused here before the binary runs.
    """
    from . import fleet_hub

    state, version = schema_state(db_path)
    if state == "fresh":
        return (
            f"{ENGINE_LOG} schema fresh: delegated to brigade-hub (Rust creates canonical "
            f"v{fleet_hub.SCHEMA_VERSION}; Python init_db skipped)"
        )
    if state == "current":
        return (
            f"{ENGINE_LOG} schema current v{version}: delegated to brigade-hub (Rust validates "
            "schema, applies additive repairs, and ensures WAL; Python init_db skipped)"
        )
    return (
        f"{ENGINE_LOG} schema legacy v{version}: delegated to brigade-hub (Rust migrates "
        f"v{version} to canonical v{fleet_hub.SCHEMA_VERSION}; Python init_db skipped)"
    )


def ensure_schema_with_rust(
    db_path: Path,
    *,
    env: Mapping[str, str] | None = None,
    timeout: float = 120.0,
) -> dict[str, Any] | None:
    """Run ``brigade-hub ensure-schema --db <db_path>`` via a verified Rust binary.

    Returns the parsed JSON payload on success, or ``None`` when ``brigade-hub``
    is unavailable (non-Linux, not installed, checksum/install mismatch, or an
    older binary that predates ``ensure-schema``) so callers can fall back to
    Python ``fleet_hub.init_db``. Raises ``EngineError`` when a verified binary
    runs and refuses or fails the schema operation.
    """
    if not sys.platform.startswith("linux"):
        return None
    environ = os.environ if env is None else env
    try:
        binary = resolve_binary(None, None, env=environ)
        image = open_binary(binary)
    except (EngineError, ValueError, OSError):
        return None
    target = Path(db_path).expanduser()
    try:
        try:
            proc = subprocess.run(
                [str(binary.path), "ensure-schema", "--db", str(target)],
                executable=f"/proc/self/fd/{image}",
                pass_fds=(image,),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EngineError(f"brigade-hub ensure-schema failed: {exc}") from exc
    finally:
        os.close(image)
    if proc.returncode == 2:
        # Older brigade-hub binaries without the ensure-schema subcommand exit 2.
        return None
    lines = [line.rstrip("\r") for line in proc.stdout.split("\n") if line.strip()]
    payload: Any = None
    if lines:
        try:
            payload = json.loads(lines[-1])
        except json.JSONDecodeError:
            payload = None
    if proc.returncode == 0 and isinstance(payload, dict) and payload.get("ok") is True:
        return payload
    detail = (
        payload.get("error")
        if isinstance(payload, dict) and isinstance(payload.get("error"), str)
        else (proc.stderr.strip() or proc.stdout.strip() or f"exit status {proc.returncode}")
    )
    raise EngineError(f"brigade-hub ensure-schema refused {target}: {detail}")


def exit_code(returncode: int) -> int:
    # A child killed by signal N reports -N; a shell reports 128 + N.
    return 128 - returncode if returncode < 0 else returncode


def _env_number(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise EngineError(f"{name} must be a number") from exc
    if value <= 0:
        raise EngineError(f"{name} must be positive")
    return value


def run(
    *,
    host: str,
    port: int,
    db_path: Path,
    token_file: Path | None,
    allow_admin_writes: bool,
    require_sealed: bool,
    deck_config_path: Path | None,
    trust_tailscale_identity: bool,
    trust_forwarded_proto: bool,
    route_modes: Sequence[str] = (),
    memory_config: Path | None = None,
    hub_binary: Path | None = None,
    hub_sha256: str | None = None,
    hub_sha256_file: Path | None = None,
    env: Mapping[str, str] | None = None,
    healthy: Callable[[str], bool] = healthy,
    only_loopback: Callable[[], bool] = only_loopback,
) -> int:
    environ = os.environ if env is None else env
    try:
        if not sys.platform.startswith("linux"):
            raise EngineError("--engine rust runs on Linux only; brigade-hub ships for linux-amd64 and linux-arm64")
        interval = _env_number(environ, "BRIGADE_HUB_WATCHDOG_INTERVAL", WATCHDOG_INTERVAL)
        failures = int(_env_number(environ, "BRIGADE_HUB_WATCHDOG_FAILURES", WATCHDOG_FAILURES))
        startup = _env_number(environ, "BRIGADE_HUB_WATCHDOG_STARTUP", STARTUP_SECONDS)
        watch_namespace = environ.get("BRIGADE_HUB_WATCHDOG_NETNS", "") == "1"
        binary = resolve_binary(hub_binary, hub_sha256, hub_sha256_file=hub_sha256_file, env=environ)
        image = open_binary(binary)
    except EngineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    db_path = Path(db_path).expanduser()
    try:
        try:
            schema_message = prepare_schema(db_path)
        except EngineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001 - schema classification raises sqlite3, OS and hub errors alike
            print(f"error: fleet hub database: {exc}", file=sys.stderr)
            return 2
        print(schema_message, flush=True)
        argv = hub_argv(
            binary.path,
            host=host,
            port=port,
            db_path=db_path,
            token_file=token_file,
            allow_admin_writes=allow_admin_writes,
            require_sealed=require_sealed,
            deck_config_path=deck_config_path,
            trust_tailscale_identity=trust_tailscale_identity,
            trust_forwarded_proto=trust_forwarded_proto,
            route_modes=route_modes,
            memory_config=memory_config,
        )
        resolved, error = resolve_with_deadline(host)
        if error:
            print(f"error: --host lookup {error}", file=sys.stderr)
            return 2
        return _supervise(
            argv,
            resolved=resolved,
            image=image,
            detail=(
                f"brigade-hub front, managed Python upstream; db {db_path}; "
                f"route modes {', '.join(route_modes) or 'defaults'}"
                + (f"; memory config {memory_config}" if memory_config is not None else "")
            ),
            interval=interval,
            failures=failures,
            startup=startup,
            watch_namespace=watch_namespace,
            healthy=healthy,
            only_loopback=only_loopback,
        )

    finally:
        # brigade-hub has its own copy of the descriptor once it is running.
        os.close(image)


def _supervise(
    argv: list[str],
    *,
    resolved: frozenset[str] = frozenset({"127.0.0.1"}),
    image: int | None = None,
    detail: str,
    interval: float,
    failures: int,
    startup: float,
    watch_namespace: bool,
    healthy: Callable[[str], bool],
    only_loopback: Callable[[], bool],
) -> int:
    child: subprocess.Popen[bytes] | None = None
    pending: int | None = None
    stopping = False
    # The managed upstream runs this interpreter, so both engines come from
    # one Brigade install unless the operator names another.
    child_env = dict(os.environ)
    child_env.setdefault("BRIGADE_HUB_PYTHON", sys.executable)
    child_env.pop("BRIGADE_HUB_EXE_FD", None)
    if image is not None:
        # brigade-hub closes this descriptor of its own image at start, so
        # neither it nor its Python upstream keeps it.
        child_env["BRIGADE_HUB_EXE_FD"] = str(image)

    def send(signum: int) -> None:
        if child is None:
            return
        try:
            child.send_signal(signum)
        except ProcessLookupError:
            pass

    def forward(signum: int, _frame: object) -> None:
        # Installed before the child exists, so a stop during the spawn is
        # kept and forwarded below instead of killing this process.
        nonlocal stopping, pending
        stopping = True
        if child is None:
            pending = signum
        else:
            send(signum)

    previous_handlers = {sig: signal.signal(sig, forward) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        # brigade-hub starts with both blocked (the mask survives fork and
        # exec) and unblocks them once its handlers exist, so a stop forwarded
        # right after the spawn never meets its pre-main default action.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
        try:
            # The checked descriptor is what runs (`image`), and argv[0] keeps
            # the binary's name for process listings and the S31 checks.
            child = subprocess.Popen(
                argv,
                executable=None if image is None else f"/proc/self/fd/{image}",
                pass_fds=() if image is None else (image,),
                stdin=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=child_env,
            )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        if pending is not None:
            send(pending)
        bound: list[tuple[str, int]] = []
        relay = threading.Thread(target=_relay_stderr, args=(child, bound), daemon=True)
        relay.start()
        reason = _watch(
            child,
            resolved=resolved,
            bound=bound,
            detail=detail,
            interval=interval,
            failures=failures,
            startup=startup,
            watch_namespace=watch_namespace,
            healthy=healthy,
            only_loopback=only_loopback,
            stopping=lambda: stopping,
        )
        if reason is not None:
            print(f"brigade fleet hub watchdog: {reason}; stopping brigade-hub", file=sys.stderr, flush=True)
            send(signal.SIGTERM)
            try:
                child.wait(timeout=STOP_GRACE)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            return 1
        returncode = child.wait()
        relay.join(timeout=2)
    finally:
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
    if returncode == 0 and stopping:
        print(STOPPED, flush=True)
    elif not stopping:
        print(f"brigade-hub exited with {returncode}", file=sys.stderr, flush=True)
    return exit_code(returncode)


def _relay_stderr(child: subprocess.Popen[bytes], bound: list[tuple[str, int]]) -> None:
    """Copy brigade-hub's stderr through, and record the address it reports binding.

    With `--port 0` only brigade-hub knows its port, so the watchdog and the
    listening line wait for this.
    """
    stream = child.stderr
    if stream is None:
        return
    out = getattr(sys.stderr, "buffer", None)
    for line in iter(stream.readline, b""):
        if not bound and (address := bound_address(line)) is not None:
            bound.append(address)
        try:
            if out is not None:
                out.write(line)
            else:
                sys.stderr.write(line.decode("utf-8", "replace"))
            sys.stderr.flush()
        except (OSError, ValueError):
            pass
    stream.close()


def _watch(
    child: subprocess.Popen[bytes],
    *,
    resolved: frozenset[str],
    bound: list[tuple[str, int]],
    detail: str,
    interval: float,
    failures: int,
    startup: float,
    watch_namespace: bool,
    healthy: Callable[[str], bool],
    only_loopback: Callable[[], bool],
    stopping: Callable[[], bool],
) -> str | None:
    """Wait for the child to exit, or return why the watchdog must stop it."""
    started = time.monotonic()
    served = False
    sick = lonely = 0
    next_check = started
    while child.poll() is None:
        if stopping():
            return None
        now = time.monotonic()
        if now >= next_check and not bound:
            # Not bound yet: nothing to probe.
            if now - started > startup:
                return f"/health did not answer within {startup:g} s of startup"
            next_check = now + POLL_SECONDS
        elif now >= next_check:
            url = probe_url(bound[0], resolved)
            if url is None:
                return f"brigade-hub reported a non-loopback address {bound[0][0]!r}; refusing to probe it"
            if healthy(url):
                if not served:
                    address = url.removeprefix("http://").removesuffix("/health")
                    print(f"{STARTED} {address} ({detail})", flush=True)
                    served = True
                sick = 0
            elif served:
                sick += 1
            elif now - started > startup:
                return f"/health did not answer within {startup:g} s of startup"
            lonely = lonely + 1 if watch_namespace and only_loopback() else 0
            if sick >= failures:
                return f"/health failed {failures} checks in a row"
            if lonely >= failures:
                return f"no network interface but loopback in {failures} checks"
            # Check quickly until the first answer, then at the interval.
            next_check = now + (interval if served else POLL_SECONDS)
        try:
            child.wait(timeout=POLL_SECONDS)
        except subprocess.TimeoutExpired:
            pass
    return None
