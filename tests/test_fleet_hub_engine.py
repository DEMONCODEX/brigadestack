"""`brigade fleet serve --engine rust` (S10): binary checks, refusals and the watchdog."""

from __future__ import annotations

import argparse
import hashlib
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

import brigade
from brigade import component_install, component_paths, component_state, fleet_hub, fleet_hub_engine
from brigade.cli import fleet as fleet_cli

linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="brigade-hub ships for Linux only; these run or check the binary (O_NOFOLLOW, owner and mode bits, /proc)",
)


# A stand-in brigade-hub. Like the real one it unblocks the stop signals it
# inherits blocked, and it exits 0 on SIGTERM.
_PRELUDE = (
    "import os, signal, sys, time\n"
    "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
    "signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM, signal.SIGINT})\n"
    # brigade-hub reports its bound address on stderr; the watchdog waits for it.
    "sys.stderr.write('listening on 127.0.0.1:3774\\n'); sys.stderr.flush()\n"
)
SERVE = "while True:\n    time.sleep(0.05)\n"


def _fake_hub(tmp_path: Path, body: str) -> tuple[Path, str]:
    path = tmp_path / "brigade-hub"
    path.write_text(f"#!{sys.executable}\n" + _PRELUDE + body)
    path.chmod(0o755)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


UPGRADE_FIXTURES = Path(__file__).resolve().parents[1] / "engines/hub/schema/upgrade-fixtures"


def _legacy_database(path: Path, version: int = 45) -> Path:
    with sqlite3.connect(path) as conn:
        conn.executescript((UPGRADE_FIXTURES / f"schema-{version}.sql").read_text(encoding="utf-8"))
    return path


@pytest.fixture(autouse=True)
def _short_stop_grace(monkeypatch):
    monkeypatch.setattr(fleet_hub_engine, "STOP_GRACE", 5.0)


def _run(tmp_path: Path, binary: Path, digest: str, *, env: dict[str, str] | None = None, **kwargs) -> int:
    return fleet_hub_engine.run(
        host="127.0.0.1",
        port=3774,
        db_path=tmp_path / "hub.db",
        token_file=None,
        allow_admin_writes=False,
        require_sealed=False,
        deck_config_path=None,
        trust_tailscale_identity=False,
        trust_forwarded_proto=False,
        hub_binary=binary,
        hub_sha256=digest,
        env=env if env is not None else {},
        **kwargs,
    )


def test_hub_argv_keeps_every_serve_flag_and_route_modes(tmp_path):
    argv = fleet_hub_engine.hub_argv(
        Path("/opt/brigade-hub"),
        host="127.0.0.1",
        port=4000,
        db_path=tmp_path / "hub.db",
        token_file=tmp_path / "token",
        allow_admin_writes=True,
        require_sealed=True,
        deck_config_path=tmp_path / "deck.json",
        trust_tailscale_identity=True,
        trust_forwarded_proto=True,
        route_modes=("claims=native", "memory=native"),
        memory_config=tmp_path / "hub.toml",
    )
    assert argv == [
        str(Path("/opt/brigade-hub")),
        "--host",
        "127.0.0.1",
        "--port",
        "4000",
        "--db",
        str(tmp_path / "hub.db"),
        "--token-file",
        str(tmp_path / "token"),
        "--deck-config",
        str(tmp_path / "deck.json"),
        "--memory-config",
        str(tmp_path / "hub.toml"),
        "--allow-admin-writes",
        "--require-sealed",
        "--trust-tailscale-identity",
        "--trust-forwarded-proto",
        "--route-mode",
        "claims=native",
        "--route-mode",
        "memory=native",
    ]


def test_resolve_binary_requires_binary_and_checksum_together(tmp_path):
    with pytest.raises(fleet_hub_engine.EngineError, match="needs --hub-sha256 or --hub-sha256-file"):
        fleet_hub_engine.resolve_binary(tmp_path / "hub", None)
    with pytest.raises(fleet_hub_engine.EngineError, match="needs --hub-sha256 or --hub-sha256-file"):
        fleet_hub_engine.resolve_binary(None, "a" * 64)
    with pytest.raises(fleet_hub_engine.EngineError, match="cannot be used together"):
        fleet_hub_engine.resolve_binary(tmp_path / "hub", "a" * 64, hub_sha256_file=tmp_path / "sum")
    with pytest.raises(fleet_hub_engine.EngineError, match="64 hexadecimal"):
        fleet_hub_engine.resolve_binary(tmp_path / "hub", "xyz")


def _install_state(tmp_path: Path, *, version: str, components: dict[str, Path]) -> dict[str, str]:
    env = {
        "HOME": str(tmp_path / "home"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "LOCALAPPDATA": str(tmp_path / "localappdata"),
    }
    # This host's roots, as `brigade setup` and resolve_binary use them.
    roots = component_install.resolve_roots(env=env)
    records = {
        cid: component_state.InstalledComponentRecord(
            component_revision="a" * 40,
            asset_name=f"{cid}-linux-amd64",
            byte_size=path.stat().st_size,
            sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            download_url=f"https://example.invalid/{cid}-linux-amd64",
            executable=str(path),
        )
        for cid, path in components.items()
    }
    state = component_state.InstalledState(
        schema_version=component_state.SCHEMA_VERSION,
        brigade_version=version,
        manifest_revision="fixture",
        platform="linux-amd64",
        installed_at="2026-11-08T00:00:00+00:00",
        components=records,
    )
    path = Path(component_paths.installed_state_path(roots.data_root))
    path.parent.mkdir(parents=True, exist_ok=True)
    component_state.write_installed_state(path, state)
    return env


def test_resolve_binary_reads_a_checksum_file_like_sha256sum_writes(tmp_path):
    checksum = tmp_path / "brigade-hub.sha256"
    checksum.write_text("A" * 64 + "  brigade-hub\n")
    binary = fleet_hub_engine.resolve_binary(tmp_path / "hub", None, hub_sha256_file=checksum)
    assert binary.sha256 == "a" * 64
    with pytest.raises(fleet_hub_engine.EngineError, match="cannot read a SHA-256"):
        fleet_hub_engine.resolve_binary(tmp_path / "hub", None, hub_sha256_file=tmp_path / "absent")
    checksum.write_text("")
    with pytest.raises(fleet_hub_engine.EngineError, match="cannot read a SHA-256"):
        fleet_hub_engine.resolve_binary(tmp_path / "hub", None, hub_sha256_file=checksum)


def test_resolve_binary_reads_the_setup_record(tmp_path):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version=brigade.__version__, components={"brigade-hub": hub})
    binary = fleet_hub_engine.resolve_binary(None, None, env=env)
    assert (binary.path, binary.sha256) == (hub, digest)


def test_resolve_binary_names_setup_when_the_hub_is_not_installed(tmp_path):
    other, _ = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version=brigade.__version__, components={"sessionfind": other})
    with pytest.raises(fleet_hub_engine.EngineError, match="brigade setup --component brigade-hub"):
        fleet_hub_engine.resolve_binary(None, None, env=env)


def test_resolve_binary_refuses_a_hub_from_another_release(tmp_path):
    hub, _ = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version="0.0.1", components={"brigade-hub": hub})
    with pytest.raises(fleet_hub_engine.EngineError, match="from Brigade 0.0.1"):
        fleet_hub_engine.resolve_binary(None, None, env=env)


def _refused(binary: fleet_hub_engine.Binary, match: str) -> None:
    with pytest.raises(fleet_hub_engine.EngineError, match=match):
        os.close(fleet_hub_engine.open_binary(binary))


@linux_only
def test_open_binary_checks_the_descriptor_it_returns(tmp_path):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    fd = fleet_hub_engine.open_binary(fleet_hub_engine.Binary(hub, digest, "test"))
    try:
        assert os.path.samestat(os.fstat(fd), os.stat(hub))
    finally:
        os.close(fd)
    _refused(fleet_hub_engine.Binary(hub, "0" * 64, "test"), "does not match the checksum")
    _refused(fleet_hub_engine.Binary(tmp_path / "absent", digest, "test"), "missing")
    hub.chmod(0o644)
    _refused(fleet_hub_engine.Binary(hub, digest, "test"), "not executable")


@linux_only
@pytest.mark.parametrize("mode", [0o775, 0o757], ids=["group-writable", "world-writable"])
def test_open_binary_refuses_a_binary_others_can_write(tmp_path, mode):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    hub.chmod(mode)
    _refused(fleet_hub_engine.Binary(hub, digest, "test"), "writable by its group or others")


@linux_only
def test_open_binary_refuses_a_symlink_and_a_directory(tmp_path):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    link = tmp_path / "link"
    link.symlink_to(hub)
    _refused(fleet_hub_engine.Binary(link, digest, "test"), "cannot open brigade-hub binary")
    _refused(fleet_hub_engine.Binary(tmp_path, digest, "test"), "not a regular file")


@linux_only
def test_open_binary_refuses_a_binary_owned_by_another_user(tmp_path, monkeypatch):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    monkeypatch.setattr(fleet_hub_engine.os, "geteuid", lambda: os.stat(hub).st_uid + 1)
    if os.stat(hub).st_uid == 0:
        pytest.skip("root owns the fixture, which is always allowed")
    _refused(fleet_hub_engine.Binary(hub, digest, "test"), "not root or this user")


@linux_only
def test_a_binary_swapped_after_the_check_never_runs(tmp_path, monkeypatch):
    ran = tmp_path / "ran"
    original, digest = _fake_hub(tmp_path, f"open({str(ran)!r}, 'w').write('original')\n")
    impostor = tmp_path / "impostor"
    impostor.write_text(f"#!{sys.executable}\nopen({str(ran)!r}, 'w').write('impostor')\n")
    impostor.chmod(0o755)
    real_init = fleet_hub.init_db

    def init_then_swap(path, *args, **kwargs):
        # Between the digest check and the exec, replace the directory entry.
        conn = real_init(path, *args, **kwargs)
        os.replace(impostor, original)
        return conn

    # A legacy database makes the Python fallback run init_db, so the swap
    # lands between the digest check and the exec.
    _legacy_database(tmp_path / "hub.db")
    monkeypatch.setattr(fleet_hub, "init_db", init_then_swap)
    _run(tmp_path, original, digest)
    assert ran.read_text() == "original"


@linux_only
def test_port_zero_never_probes_port_zero(tmp_path, capsys):
    script = tmp_path / "brigade-hub"
    script.write_text(
        f"#!{sys.executable}\nimport sys, time\n"
        "sys.stderr.write('starting\\nlistening on [::1]:43123\\n'); sys.stderr.flush()\ntime.sleep(1)\n"
    )
    script.chmod(0o755)
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    probed: list[str] = []
    code = fleet_hub_engine.run(
        host="::1",
        port=0,
        db_path=tmp_path / "hub.db",
        token_file=None,
        allow_admin_writes=False,
        require_sealed=False,
        deck_config_path=None,
        trust_tailscale_identity=False,
        trust_forwarded_proto=False,
        hub_binary=script,
        hub_sha256=digest,
        env=_watchdog_env(),
        healthy=lambda url: probed.append(url) or True,
        only_loopback=lambda: False,
    )
    assert code == 0
    assert probed and set(probed) == {"http://[::1]:43123/health"}
    captured = capsys.readouterr()
    assert "listening on [::1]:43123 (" in captured.out
    # brigade-hub's own stderr still reaches ours.
    assert "starting" in captured.err


@linux_only
def test_a_child_reporting_a_foreign_host_is_never_probed_and_the_start_is_refused(tmp_path, capsys):
    hub, digest = _fake_hub(
        tmp_path,
        # Replaces the prelude's line: this child claims a host on the network.
        "sys.stderr.write('listening on 198.51.100.5:8080\\n'); sys.stderr.flush()\n" + SERVE,
    )
    hub.write_text(hub.read_text().replace("listening on 127.0.0.1:3774", "starting"))
    digest = hashlib.sha256(hub.read_bytes()).hexdigest()
    probed: list[str] = []
    code = _run(
        tmp_path,
        hub,
        digest,
        env=_watchdog_env(),
        healthy=lambda url: probed.append(url) or True,
        only_loopback=lambda: False,
    )
    assert code == 1
    assert probed == []
    captured = capsys.readouterr()
    assert "reported a non-loopback address '198.51.100.5'" in captured.err
    assert "listening on 198.51.100.5" not in captured.out


@pytest.mark.parametrize(
    ("configured", "reported", "url"),
    [
        ("127.0.0.1", ("127.0.0.1", 4000), "http://127.0.0.1:4000/health"),
        ("0.0.0.0", ("0.0.0.0", 4000), "http://127.0.0.1:4000/health"),
        ("::", ("::", 4000), "http://[::1]:4000/health"),
        ("::1", ("::1", 4000), "http://[::1]:4000/health"),
        # Loopback is always safe to probe, where the hub reports it bound.
        ("127.0.0.1", ("127.0.0.2", 4000), "http://127.0.0.2:4000/health"),
        # A numeric configured host resolves to itself.
        ("203.0.113.7", ("203.0.113.7", 4000), "http://203.0.113.7:4000/health"),
        ("127.0.0.1", ("198.51.100.5", 8080), None),
        ("127.0.0.1", ("evil.example", 8080), None),
        ("203.0.113.7", ("203.0.113.8", 4000), None),
    ],
)
def test_probe_url_reaches_only_loopback_or_the_configured_addresses(configured, reported, url):
    assert fleet_hub_engine.probe_url(reported, fleet_hub_engine.resolve_host(configured)) == url


def _resolving(monkeypatch, name: str, address: str) -> None:
    """Make `name` resolve to one documentation address, as DNS would."""
    real = fleet_hub_engine.socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        if host == name:
            return [(fleet_hub_engine.socket.AF_INET, fleet_hub_engine.socket.SOCK_STREAM, 6, "", (address, 0))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(fleet_hub_engine.socket, "getaddrinfo", getaddrinfo)


def test_a_hostname_resolves_once_to_the_addresses_it_may_bind(monkeypatch):
    _resolving(monkeypatch, "hub.test", "203.0.113.7")
    resolved = fleet_hub_engine.resolve_host("hub.test")
    assert resolved == {"203.0.113.7"}
    assert fleet_hub_engine.probe_url(("203.0.113.7", 4000), resolved) == "http://203.0.113.7:4000/health"
    assert fleet_hub_engine.probe_url(("203.0.113.8", 4000), resolved) is None
    assert fleet_hub_engine.resolve_host("unresolvable.invalid") == frozenset()


def _hostname_run(tmp_path, monkeypatch, reported: str):
    _resolving(monkeypatch, "hub.test", "203.0.113.7")
    hub, _ = _fake_hub(tmp_path, SERVE)
    hub.write_text(hub.read_text().replace("listening on 127.0.0.1:3774", f"listening on {reported}"))
    digest = hashlib.sha256(hub.read_bytes()).hexdigest()
    probed: list[str] = []
    code = fleet_hub_engine.run(
        host="hub.test",
        port=4000,
        db_path=tmp_path / "hub.db",
        token_file=None,
        allow_admin_writes=False,
        require_sealed=False,
        deck_config_path=None,
        trust_tailscale_identity=False,
        trust_forwarded_proto=False,
        hub_binary=hub,
        hub_sha256=digest,
        env=_watchdog_env(BRIGADE_HUB_WATCHDOG_FAILURES="1"),
        # Healthy at first, then failing, so the watchdog ends the run.
        healthy=lambda url: probed.append(url) or len(probed) == 1,
        only_loopback=lambda: False,
    )
    return code, probed


@linux_only
def test_a_hostname_bound_to_its_resolved_address_is_accepted_and_probed(tmp_path, monkeypatch, capsys):
    code, probed = _hostname_run(tmp_path, monkeypatch, "203.0.113.7:4000")
    # The first probe succeeded and printed the banner; the watchdog stopped it later.
    assert probed and set(probed) == {"http://203.0.113.7:4000/health"}
    assert code == 1
    captured = capsys.readouterr()
    assert "listening on 203.0.113.7:4000 (" in captured.out
    assert "non-loopback address" not in captured.err


@linux_only
def test_a_hostname_child_reporting_another_address_is_refused(tmp_path, monkeypatch, capsys):
    code, probed = _hostname_run(tmp_path, monkeypatch, "203.0.113.8:4000")
    assert code == 1
    assert probed == []
    assert "reported a non-loopback address '203.0.113.8'" in capsys.readouterr().err


class _Stub:
    """A stub hub on loopback answering `/health` with one fixed status."""

    def __init__(self, status: int):
        import http.server
        import threading

        seen = self.paths = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(status)
                if status == 302:
                    self.send_header("Location", "http://192.0.2.1:9/health")
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/health"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.mark.parametrize("variable", ["HTTP_PROXY", "http_proxy", "ALL_PROXY"])
def test_the_probe_ignores_proxy_settings(monkeypatch, variable):
    # 192.0.2.1 (RFC 5737) never answers, so a probe sent through it would fail.
    monkeypatch.setenv(variable, "http://192.0.2.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    stub = _Stub(200)
    try:
        assert fleet_hub_engine.healthy(stub.url) is True
        assert stub.paths == ["/health"]
    finally:
        stub.close()


def test_a_redirect_is_unhealthy_and_never_followed():
    stub = _Stub(302)
    try:
        assert fleet_hub_engine.healthy(stub.url) is False
        # One request, to the stub only: the Location was not followed.
        assert stub.paths == ["/health"]
    finally:
        stub.close()


def test_the_probe_reports_an_unreachable_or_malformed_target_as_unhealthy():
    stub = _Stub(200)
    port = stub.server.server_address[1]
    stub.close()
    assert fleet_hub_engine.healthy(f"http://127.0.0.1:{port}/health") is False
    assert fleet_hub_engine.healthy("not a url") is False


def test_bound_address_reads_brigade_hub_listening_lines():
    assert fleet_hub_engine.bound_address(b"listening on 127.0.0.1:3774\n") == ("127.0.0.1", 3774)
    assert fleet_hub_engine.bound_address(b"listening on [::1]:40000\n") == ("::1", 40000)
    assert fleet_hub_engine.bound_address(b"listening on nowhere\n") is None
    assert fleet_hub_engine.bound_address(b"error: listening on 1.2.3.4:5\n") is None


@linux_only
def test_altered_binary_never_runs_and_never_touches_the_database(tmp_path, capsys):
    marker = tmp_path / "ran"
    hub, _ = _fake_hub(tmp_path, f"open({str(marker)!r}, 'w').close()\n")
    assert _run(tmp_path, hub, "0" * 64) == 2
    assert "does not match the checksum" in capsys.readouterr().err
    assert not marker.exists()
    assert not (tmp_path / "hub.db").exists()


@linux_only
def test_newer_schema_is_refused_before_the_hub_starts(tmp_path, capsys):
    marker = tmp_path / "ran"
    hub, digest = _fake_hub(tmp_path, f"open({str(marker)!r}, 'w').close()\n")
    fleet_hub.init_db(tmp_path / "hub.db").close()
    with sqlite3.connect(tmp_path / "hub.db") as conn:
        conn.execute(f"PRAGMA user_version={fleet_hub.SCHEMA_VERSION + 1}")
    assert _run(tmp_path, hub, digest) == 2
    assert f"has schema version {fleet_hub.SCHEMA_VERSION + 1}" in capsys.readouterr().err
    assert not marker.exists()


def test_schema_state_classifies_without_schema_or_row_writes(tmp_path):
    missing = tmp_path / "missing.db"
    assert fleet_hub_engine.schema_state(missing) == ("fresh", 0)
    assert not missing.exists()

    empty = tmp_path / "empty.db"
    empty.touch()
    assert fleet_hub_engine.schema_state(empty) == ("fresh", 0)
    assert empty.stat().st_size == 0

    current = tmp_path / "current.db"
    fleet_hub.init_db(current).close()
    with sqlite3.connect(current) as conn:
        before_version = conn.execute("PRAGMA user_version").fetchone()[0]
        before_journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert fleet_hub_engine.schema_state(current) == ("current", fleet_hub.SCHEMA_VERSION)
    with sqlite3.connect(current) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == before_version
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == before_journal

    legacy = _legacy_database(tmp_path / "legacy.db")
    assert fleet_hub_engine.schema_state(legacy) == ("legacy", 45)
    with sqlite3.connect(legacy) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 45

    newer = tmp_path / "newer.db"
    fleet_hub.init_db(newer).close()
    with sqlite3.connect(newer) as conn:
        conn.execute(f"PRAGMA user_version={fleet_hub.SCHEMA_VERSION + 1}")
    with pytest.raises(fleet_hub.FleetHubUnsupportedSchema, match=f"has schema version {fleet_hub.SCHEMA_VERSION + 1}"):
        fleet_hub_engine.schema_state(newer)

    negative = tmp_path / "negative.db"
    fleet_hub.init_db(negative).close()
    with sqlite3.connect(negative) as conn:
        conn.execute("PRAGMA user_version=-1")
    with pytest.raises(fleet_hub.FleetHubUnsupportedSchema, match="invalid schema version -1"):
        fleet_hub_engine.schema_state(negative)


def test_prepare_schema_delegates_fresh_and_current_to_rust_without_python_init_db(tmp_path, monkeypatch):
    current = tmp_path / "current.db"
    fleet_hub.init_db(current).close()
    with sqlite3.connect(current) as conn:
        conn.execute("PRAGMA journal_mode=DELETE")
    missing = tmp_path / "missing.db"
    empty = tmp_path / "empty.db"
    empty.touch()

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("Python init_db must not run for fresh or current v51")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    for path in (missing, empty):
        message = fleet_hub_engine.prepare_schema(path)
        assert "schema fresh: delegated to brigade-hub" in message
        assert f"canonical v{fleet_hub.SCHEMA_VERSION}" in message
        assert "Python init_db skipped" in message
    assert not missing.exists()
    assert empty.stat().st_size == 0
    message = fleet_hub_engine.prepare_schema(current)
    assert f"schema current v{fleet_hub.SCHEMA_VERSION}: delegated to brigade-hub" in message
    assert "Python init_db skipped" in message
    with sqlite3.connect(current) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"


def test_prepare_schema_delegates_legacy_to_rust_without_python_init_db(tmp_path, monkeypatch):
    legacy = _legacy_database(tmp_path / "legacy.db")

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("Python init_db must not run for legacy databases on --engine rust")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    message = fleet_hub_engine.prepare_schema(legacy)
    assert message == (
        f"brigade fleet hub engine: schema legacy v45: delegated to brigade-hub (Rust migrates "
        f"v45 to canonical v{fleet_hub.SCHEMA_VERSION}; Python init_db skipped)"
    )
    with sqlite3.connect(legacy) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 45


@linux_only
def test_fresh_schema_is_delegated_then_runs_the_hub_with_this_interpreter(tmp_path, monkeypatch, capsys):
    seen = tmp_path / "seen"
    db_path = tmp_path / "hub.db"
    hub, digest = _fake_hub(
        tmp_path,
        f"open({str(seen)!r}, 'w').write('\\n'.join([str(os.path.exists({str(db_path)!r})), "
        "os.environ['BRIGADE_HUB_PYTHON'], *sys.argv[1:]]))\nsys.exit(3)\n",
    )

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("Python init_db must not run for a fresh database")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    assert _run(tmp_path, hub, digest, route_modes=("claims=native",)) == 3
    lines = seen.read_text().splitlines()
    assert lines[0] == "False", "Python created the fresh database before brigade-hub started"
    assert lines[1] == (os.environ.get("BRIGADE_HUB_PYTHON") or sys.executable)
    assert lines[2:4] == ["--host", "127.0.0.1"]
    assert lines[-2:] == ["--route-mode", "claims=native"]
    # With no memory config named, brigade-hub keeps its default beside the database.
    assert "--memory-config" not in lines
    assert not db_path.exists(), "the Python engine created a fresh database instead of delegating it"
    captured = capsys.readouterr()
    assert "schema fresh: delegated to brigade-hub" in captured.out
    assert "Python init_db skipped" in captured.out
    assert "brigade-hub exited with 3" in captured.err


@linux_only
def test_legacy_schema_is_delegated_to_rust_without_python_migration(tmp_path, monkeypatch, capsys):
    _legacy_database(tmp_path / "hub.db")
    seen = tmp_path / "seen"
    hub, digest = _fake_hub(
        tmp_path,
        "import sqlite3\n"
        "from pathlib import Path\n"
        f"db = sqlite3.connect({str(tmp_path / 'hub.db')!r})\n"
        "version = db.execute('PRAGMA user_version').fetchone()[0]\n"
        "journal = db.execute('PRAGMA journal_mode').fetchone()[0]\n"
        f"Path({str(seen)!r}).write_text(f'{{version}} {{journal}}')\n",
    )

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("Python init_db must not run for a legacy database on --engine rust")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    assert _run(tmp_path, hub, digest) == 0
    assert seen.read_text() == "45 delete"
    captured = capsys.readouterr()
    assert (
        "schema legacy v45: delegated to brigade-hub (Rust migrates v45 to canonical v51; Python init_db skipped)"
        in captured.out
    )


@linux_only
def test_a_restored_v51_journal_file_is_delegated_without_python_writes(tmp_path, monkeypatch, capsys):
    # `fleet restore` publishes its file with journal_mode=DELETE. For a
    # current v51 schema the Python engine must leave it to brigade-hub, whose
    # Rust schema owner validates the contract and switches WAL before serving.
    fleet_hub.init_db(tmp_path / "hub.db").close()
    with sqlite3.connect(tmp_path / "hub.db") as conn:
        conn.execute("PRAGMA journal_mode=DELETE")
    seen = tmp_path / "journal"
    hub, digest = _fake_hub(
        tmp_path,
        "import sqlite3\n"
        f"db = sqlite3.connect({str(tmp_path / 'hub.db')!r})\n"
        f"open({str(seen)!r}, 'w').write(db.execute('PRAGMA journal_mode').fetchone()[0])\n",
    )

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("Python init_db must not run for current v51")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    assert _run(tmp_path, hub, digest) == 0
    assert seen.read_text() == "delete"
    captured = capsys.readouterr()
    assert "schema current v51: delegated to brigade-hub" in captured.out
    assert "Python init_db skipped" in captured.out


def _watchdog_env(**extra: str) -> dict[str, str]:
    return {"BRIGADE_HUB_WATCHDOG_INTERVAL": "0.05", "BRIGADE_HUB_WATCHDOG_FAILURES": "3", **extra}


@linux_only
def test_watchdog_stops_a_hub_whose_health_fails(tmp_path, capsys):
    hub, digest = _fake_hub(tmp_path, SERVE)
    answers = iter([True, True])
    started = time.monotonic()
    code = _run(
        tmp_path,
        hub,
        digest,
        env=_watchdog_env(),
        healthy=lambda _url: next(answers, False),
        only_loopback=lambda: False,
    )
    assert code == 1
    assert time.monotonic() - started < 10
    captured = capsys.readouterr()
    assert "brigade fleet hub listening on 127.0.0.1:3774" in captured.out
    assert "/health failed 3 checks in a row" in captured.err


@linux_only
def test_watchdog_stops_a_hub_left_with_only_loopback(tmp_path, capsys):
    hub, digest = _fake_hub(tmp_path, SERVE)
    code = _run(
        tmp_path,
        hub,
        digest,
        env=_watchdog_env(BRIGADE_HUB_WATCHDOG_NETNS="1"),
        healthy=lambda _url: True,
        only_loopback=lambda: True,
    )
    assert code == 1
    assert "no network interface but loopback in 3 checks" in capsys.readouterr().err


@linux_only
def test_negative_namespace_watch_is_off_unless_asked(tmp_path):
    # Without BRIGADE_HUB_WATCHDOG_NETNS the same lonely namespace changes nothing.
    hub, digest = _fake_hub(tmp_path, "time.sleep(0.5)\n")
    assert _run(tmp_path, hub, digest, env=_watchdog_env(), healthy=lambda _url: True, only_loopback=lambda: True) == 0


@linux_only
def test_watchdog_gives_up_on_a_hub_that_never_answers(tmp_path, capsys):
    hub, digest = _fake_hub(tmp_path, SERVE)
    code = _run(
        tmp_path,
        hub,
        digest,
        env=_watchdog_env(BRIGADE_HUB_WATCHDOG_STARTUP="0.3"),
        healthy=lambda _url: False,
        only_loopback=lambda: False,
    )
    assert code == 1
    assert "did not answer within 0.3 s of startup" in capsys.readouterr().err


@linux_only
def test_stop_signal_is_forwarded_and_a_clean_exit_is_reported(tmp_path, capsys):
    # The fake hub sends this process SIGTERM, then exits 0 when it is forwarded.
    hub, digest = _fake_hub(tmp_path, "os.kill(os.getppid(), signal.SIGTERM)\n" + SERVE)
    code = _run(tmp_path, hub, digest, env=_watchdog_env(), healthy=lambda _url: True, only_loopback=lambda: False)
    assert code == 0
    assert "brigade fleet hub stopped cleanly" in capsys.readouterr().out


def test_watchdog_settings_must_be_positive_numbers(tmp_path, capsys):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    if not sys.platform.startswith("linux"):
        assert _run(tmp_path, hub, digest) == 2
        return
    assert _run(tmp_path, hub, digest, env={"BRIGADE_HUB_WATCHDOG_INTERVAL": "zero"}) == 2
    assert "must be a number" in capsys.readouterr().err
    assert _run(tmp_path, hub, digest, env={"BRIGADE_HUB_WATCHDOG_FAILURES": "-1"}) == 2
    assert "must be positive" in capsys.readouterr().err


def _serve_args(tmp_path: Path, **overrides) -> argparse.Namespace:
    values = dict(
        host="127.0.0.1",
        port=3774,
        db=tmp_path / "hub.db",
        token_file=None,
        allow_admin_writes=False,
        require_sealed=False,
        deck_config=None,
        trust_tailscale_identity=False,
        trust_forwarded_proto=False,
        engine="python",
        route_mode=[],
        memory_config=None,
        hub_binary=None,
        hub_sha256=None,
        hub_sha256_file=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("route_mode", ["claims=native"]),
        ("memory_config", Path("/etc/brigade/hub.toml")),
        ("hub_binary", Path("/opt/brigade-hub")),
        ("hub_sha256", "a" * 64),
        ("hub_sha256_file", Path("/opt/brigade-hub.sha256")),
    ],
)
def test_rust_only_flags_are_refused_with_the_python_engine(tmp_path, monkeypatch, capsys, flag, value):
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: pytest.fail("the Python hub started"))
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, **{flag: value}), environ={}) == 2
    assert "requires --engine rust" in capsys.readouterr().err


def test_engine_rust_dispatches_every_flag(tmp_path, monkeypatch):
    captured: dict[str, object] = {}
    monkeypatch.setattr(fleet_hub_engine, "run", lambda **kwargs: captured.update(kwargs) or 0)
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: pytest.fail("the Python hub started"))
    args = _serve_args(
        tmp_path,
        engine="rust",
        route_mode=["claims=native"],
        memory_config=tmp_path / "hub.toml",
        hub_binary=tmp_path / "hub",
        hub_sha256="a" * 64,
        require_sealed=True,
    )
    assert fleet_cli._dispatch_serve(args, environ={}) == 0
    assert captured["route_modes"] == ("claims=native",)
    assert captured["memory_config"] == tmp_path / "hub.toml"
    assert captured["hub_binary"] == tmp_path / "hub"
    assert captured["hub_sha256"] == "a" * 64
    assert captured["require_sealed"] is True
    assert captured["db_path"] == tmp_path / "hub.db"


@linux_only
def test_the_memory_config_reaches_the_hub_and_the_parser_takes_the_flag(tmp_path):
    """#2469: `fleet serve --engine rust --memory-config PATH` hands PATH to brigade-hub."""
    seen = tmp_path / "seen"
    hub, digest = _fake_hub(tmp_path, f"open({str(seen)!r}, 'w').write('\\n'.join(sys.argv[1:]))\nsys.exit(3)\n")
    config = tmp_path / "config" / "hub.toml"
    assert _run(tmp_path, hub, digest, route_modes=("memory=native",), memory_config=config) == 3
    lines = seen.read_text().splitlines()
    assert lines[lines.index("--memory-config") + 1] == str(config)

    parser = argparse.ArgumentParser()
    fleet_cli.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(
        ["fleet", "serve", "--host", "127.0.0.1", "--engine", "rust", "--memory-config", str(config)]
    )
    assert args.memory_config == config


def test_engine_python_runs_the_python_hub(tmp_path, monkeypatch, capsys):
    seen: dict[str, object] = {}
    monkeypatch.setattr(fleet_hub, "run", lambda **kwargs: seen.update(kwargs) or 0)
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path), environ={}) == 0
    assert seen["host"] == "127.0.0.1"
    # `--engine python` forces Python: no auto selection happens.
    assert "auto chose python" not in capsys.readouterr().out


def test_default_engine_is_auto():
    parser = argparse.ArgumentParser()
    fleet_cli.register(parser.add_subparsers(dest="command"))
    assert parser.parse_args(["fleet", "serve", "--host", "127.0.0.1"]).engine == "auto"


def test_default_engine_serves_python_and_logs_the_auto_choice(tmp_path, monkeypatch, capsys):
    """The parser default is `auto`, so a default serve with no verified binary falls back to Python."""
    seen: dict[str, object] = {}
    monkeypatch.setattr(fleet_hub, "run", lambda **kwargs: seen.update(kwargs) or 0)
    parser = argparse.ArgumentParser()
    fleet_cli.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["fleet", "serve", "--host", "127.0.0.1"])
    assert args.engine == "auto"
    assert fleet_cli._dispatch_serve(args, environ=_empty_env(tmp_path)) == 0
    out = capsys.readouterr().out
    assert "auto chose python" in out
    if sys.platform.startswith("linux"):
        assert "brigade setup --component brigade-hub" in out
    else:
        # Off Linux the engine choice stops at the platform check, before any
        # installed-hub lookup, so the setup hint is never reached.
        assert "brigade-hub runs on Linux only" in out
    assert seen["host"] == "127.0.0.1"


def _empty_env(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "LOCALAPPDATA": str(tmp_path / "localappdata"),
    }


@linux_only
def test_auto_runs_rust_when_the_installed_hub_verifies(tmp_path, monkeypatch, capsys):
    hub, _ = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version=brigade.__version__, components={"brigade-hub": hub})
    monkeypatch.setattr(fleet_hub_engine, "run", lambda **_kwargs: 0)
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: pytest.fail("the Python hub started"))
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="auto"), environ=env) == 0
    assert f"auto chose rust: {hub}" in capsys.readouterr().out


def test_auto_falls_back_to_python_without_an_installed_hub(tmp_path, monkeypatch, capsys):
    seen: dict[str, object] = {}
    monkeypatch.setattr(fleet_hub, "run", lambda **kwargs: seen.update(kwargs) or 0)
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="auto"), environ=_empty_env(tmp_path)) == 0
    out = capsys.readouterr().out
    assert "auto chose python" in out
    if sys.platform.startswith("linux"):
        assert "brigade setup --component brigade-hub" in out
    else:
        # Off Linux the engine choice stops at the platform check, before any
        # installed-hub lookup, so the setup hint is never reached.
        assert "brigade-hub runs on Linux only" in out
    assert seen["host"] == "127.0.0.1"


def test_auto_falls_back_to_python_off_linux(tmp_path, monkeypatch, capsys):
    hub, _ = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version=brigade.__version__, components={"brigade-hub": hub})
    monkeypatch.setattr(fleet_hub_engine.sys, "platform", "darwin")
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: 0)
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="auto"), environ=env) == 0
    assert "brigade-hub runs on Linux only" in capsys.readouterr().out


def test_auto_falls_back_when_the_installed_hub_does_not_verify(tmp_path, monkeypatch, capsys):
    hub, _ = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version=brigade.__version__, components={"brigade-hub": hub})
    hub.write_text(hub.read_text() + "# changed after install\n")
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: 0)
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="auto"), environ=env) == 0
    out = capsys.readouterr().out
    assert "auto chose python" in out
    if sys.platform.startswith("linux"):
        # The checksum check is `open_binary`'s, which is Linux-only (the
        # tests that run a binary are marked @linux_only for the same reason).
        assert "does not match the checksum" in out
    else:
        assert "brigade-hub runs on Linux only" in out


def test_explicit_python_wins_over_an_installed_hub(tmp_path, monkeypatch):
    hub, _ = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = _install_state(tmp_path, version=brigade.__version__, components={"brigade-hub": hub})
    monkeypatch.setattr(fleet_hub_engine, "run", lambda **_kwargs: pytest.fail("the Rust hub started"))
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: 0)
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="python"), environ=env) == 0


def test_explicit_rust_without_a_hub_fails_closed(tmp_path, capsys):
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="rust"), environ=_empty_env(tmp_path)) == 2
    err = capsys.readouterr().err
    if sys.platform.startswith("linux"):
        assert "brigade setup --component brigade-hub" in err
    else:
        # Off Linux `--engine rust` fails at the platform check, before the
        # installed-hub lookup that carries the setup hint.
        assert "--engine rust runs on Linux only" in err


def test_resolve_binary_reads_brigade_hub_binary_and_its_sidecar(tmp_path):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    (tmp_path / "brigade-hub.sha256").write_text(f"{digest}  brigade-hub\n")
    binary = fleet_hub_engine.resolve_binary(None, None, env={"BRIGADE_HUB_BINARY": str(hub)})
    assert (binary.path, binary.sha256, binary.source) == (hub, digest, "BRIGADE_HUB_BINARY")
    with pytest.raises(fleet_hub_engine.EngineError, match="needs --hub-sha256"):
        fleet_hub_engine.resolve_binary(None, None, env={"BRIGADE_HUB_BINARY": str(tmp_path / "other-hub")})


@linux_only
def test_auto_runs_a_named_binary_with_its_sidecar_checksum(tmp_path, monkeypatch, capsys):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    (tmp_path / "brigade-hub.sha256").write_text(f"{digest}  brigade-hub\n")
    env = {**_empty_env(tmp_path), "BRIGADE_HUB_BINARY": str(hub)}
    monkeypatch.setattr(fleet_hub_engine, "run", lambda **_kwargs: 0)
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: pytest.fail("the Python hub started"))
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine="auto"), environ=env) == 0
    assert "auto chose rust" in capsys.readouterr().out


@linux_only
def test_auto_falls_back_when_home_is_unset(tmp_path):
    # resolve_roots raises ValueError without HOME; auto must serve on Python, not crash.
    engine, notice = fleet_hub_engine.select_engine(_serve_args(tmp_path, engine="auto"), environ={})
    assert engine == "python"
    assert "component data root requires HOME" in notice


def test_select_engine_defaults_to_auto_without_an_engine_attribute(tmp_path):
    # The CLI parser default is `auto`; the getattr fallback must match it.
    engine, notice = fleet_hub_engine.select_engine(argparse.Namespace(), environ=_empty_env(tmp_path))
    assert engine == "python"
    assert "auto chose python" in notice


@pytest.mark.parametrize("engine", ["rust", "auto"])
@pytest.mark.parametrize("checksum", ["sha256", "sha256-file"])
@linux_only
def test_brigade_hub_binary_pairs_with_an_explicit_checksum(tmp_path, monkeypatch, engine, checksum):
    hub, digest = _fake_hub(tmp_path, "sys.exit(0)\n")
    env = {**_empty_env(tmp_path), "BRIGADE_HUB_BINARY": str(hub)}
    flags: dict[str, object] = {"hub_sha256": digest}
    if checksum == "sha256-file":
        path = tmp_path / "explicit.sha256"
        path.write_text(f"{digest}  brigade-hub\n")
        flags = {"hub_sha256_file": path}
    binary = fleet_hub_engine.resolve_binary(
        None, flags.get("hub_sha256"), hub_sha256_file=flags.get("hub_sha256_file"), env=env
    )
    assert (binary.path, binary.sha256, binary.source) == (hub, digest, "BRIGADE_HUB_BINARY")
    seen: dict[str, object] = {}
    monkeypatch.setattr(fleet_hub_engine, "run", lambda **kwargs: seen.update(kwargs) or 0)
    monkeypatch.setattr(fleet_hub, "run", lambda **_kwargs: pytest.fail("the Python hub started"))
    assert fleet_cli._dispatch_serve(_serve_args(tmp_path, engine=engine, **flags), environ=env) == 0
    assert seen["hub_binary"] is None
    assert seen["hub_sha256"] == flags.get("hub_sha256")
    assert seen["hub_sha256_file"] == flags.get("hub_sha256_file")


def test_auto_ignores_route_mode_when_it_falls_back_to_python(tmp_path, monkeypatch, capsys):
    served: dict[str, object] = {}
    monkeypatch.setattr(fleet_hub_engine, "run", lambda **_kwargs: pytest.fail("the Rust hub started"))
    monkeypatch.setattr(fleet_hub, "run", lambda **kwargs: served.update(kwargs) or 0)
    args = _serve_args(tmp_path, engine="auto", route_mode=["registration=native"])
    assert fleet_cli._dispatch_serve(args, environ=_empty_env(tmp_path)) == 0
    out = capsys.readouterr().out
    assert "auto chose python" in out
    assert "ignoring --route-mode" in out
    assert served["host"] == "127.0.0.1"
    # An explicit --engine python with --route-mode is still a contradiction.
    args = _serve_args(tmp_path, engine="python", route_mode=["registration=native"])
    assert fleet_cli._dispatch_serve(args, environ=_empty_env(tmp_path)) == 2
    assert "--route-mode requires --engine rust" in capsys.readouterr().err


def _supervise(argv):
    return fleet_hub_engine._supervise(
        argv,
        detail="test",
        interval=1.0,
        failures=3,
        startup=30.0,
        watch_namespace=False,
        healthy=lambda _url: False,
        only_loopback=lambda: False,
    )


@linux_only
def test_a_stop_that_lands_while_the_hub_is_spawning_is_forwarded(monkeypatch, capsys):
    sent = []

    class Child:
        stderr = None

        def __init__(self, argv, **_kwargs):
            # The stop lands mid-spawn: the handler runs before `child` is bound.
            os.kill(os.getpid(), signal.SIGTERM)

        def send_signal(self, signum):
            sent.append(signum)

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    previous = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    monkeypatch.setattr(fleet_hub_engine.subprocess, "Popen", Child)
    try:
        code = _supervise(["brigade-hub"])
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    assert sent == [signal.SIGTERM]
    assert code == 0
    assert capsys.readouterr().out.strip() == fleet_hub_engine.STOPPED


MASK_HUB = """
import signal, sys, time
from pathlib import Path
with open("/proc/self/status", encoding="utf-8") as status:
    blocked = next(line.split()[1] for line in status if line.startswith("SigBlk:"))
Path(sys.argv[-1]).write_text(blocked, encoding="utf-8")
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
# As brigade-hub does once its handlers exist: a held stop arrives now.
signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM, signal.SIGINT})
time.sleep(20)
sys.exit(4)
"""


@linux_only
def test_the_hub_starts_with_stop_signals_blocked_so_a_pending_stop_waits(tmp_path, monkeypatch, capsys):
    fake = tmp_path / "brigade-hub"
    fake.write_text(f"#!{sys.executable}\n{MASK_HUB}", encoding="utf-8")
    fake.chmod(0o755)
    real = subprocess.Popen

    def popen(argv, **kwargs):
        # The stop lands during the spawn; it is held, then forwarded.
        os.kill(os.getpid(), signal.SIGTERM)
        return real(argv, **kwargs)

    previous = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    monkeypatch.setattr(fleet_hub_engine.subprocess, "Popen", popen)
    try:
        code = _supervise([str(fake), str(tmp_path / "mask")])
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    blocked = int((tmp_path / "mask").read_text(encoding="utf-8"), 16)
    assert blocked & (1 << (signal.SIGTERM - 1)) and blocked & (1 << (signal.SIGINT - 1))
    # The forwarded stop reached the hub's handler, not its default action.
    assert code == 0
    assert capsys.readouterr().out.strip() == fleet_hub_engine.STOPPED
    # This process's own mask is back as it was.
    assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == mask


@linux_only
def test_ensure_schema_with_rust_invokes_verified_binary(tmp_path):
    hub, digest = _fake_hub(
        tmp_path,
        "import json, sys\n"
        "assert sys.argv[1] == 'ensure-schema'\n"
        "assert sys.argv[2].startswith('--db=')\n"
        "db = sys.argv[2].removeprefix('--db=')\n"
        "print(json.dumps({'ok': True, 'db': db, 'action': 'migrated', 'from_version': 45, 'user_version': 51}))\n",
    )
    hub.with_name(f"{hub.name}.sha256").write_text(f"{digest}  {hub.name}\n", encoding="utf-8")
    result = fleet_hub_engine.ensure_schema_with_rust(
        Path("-leading-dash.db"),
        env={"BRIGADE_HUB_BINARY": str(hub)},
    )
    assert result is not None
    assert result["ok"] is True
    assert result["action"] == "migrated"
    assert result["db"] == "-leading-dash.db"
    assert result["user_version"] == 51


@linux_only
def test_ensure_schema_with_rust_returns_none_when_unavailable_or_older_binary(tmp_path, monkeypatch):
    # No installed binary in an empty HOME -> None
    assert (
        fleet_hub_engine.ensure_schema_with_rust(
            tmp_path / "hub.db",
            env={"HOME": str(tmp_path), "XDG_DATA_HOME": str(tmp_path / "data")},
        )
        is None
    )
    # Older binary that rejects the ensure-schema subcommand with exit code 2 -> None
    hub, digest = _fake_hub(tmp_path, "import sys\nsys.exit(2)\n")
    hub.with_name(f"{hub.name}.sha256").write_text(f"{digest}  {hub.name}\n", encoding="utf-8")
    assert (
        fleet_hub_engine.ensure_schema_with_rust(
            tmp_path / "hub.db",
            env={"BRIGADE_HUB_BINARY": str(hub)},
        )
        is None
    )
    # Non-Linux -> None
    monkeypatch.setattr(fleet_hub_engine.sys, "platform", "darwin")
    assert (
        fleet_hub_engine.ensure_schema_with_rust(
            tmp_path / "hub.db",
            env={"BRIGADE_HUB_BINARY": str(hub)},
        )
        is None
    )


@linux_only
def test_ensure_schema_with_rust_raises_on_schema_refusal(tmp_path):
    hub, digest = _fake_hub(
        tmp_path,
        "import json, sys\n"
        "db = sys.argv[2].removeprefix('--db=')\n"
        "print(json.dumps({'ok': False, 'db': db, 'error': 'claim generation fence missing'}))\n"
        "sys.exit(1)\n",
    )
    hub.with_name(f"{hub.name}.sha256").write_text(f"{digest}  {hub.name}\n", encoding="utf-8")
    with pytest.raises(fleet_hub_engine.EngineError, match="claim generation fence missing"):
        fleet_hub_engine.ensure_schema_with_rust(
            tmp_path / "bad.db",
            env={"BRIGADE_HUB_BINARY": str(hub)},
        )


@linux_only
def test_ensure_schema_with_rust_handles_unicode_line_separator_in_path(tmp_path):
    hub, digest = _fake_hub(
        tmp_path,
        "import json, sys\n"
        "print(json.dumps({'ok': True, 'db': sys.argv[-1], 'action': 'created', 'user_version': 51}, ensure_ascii=False))\n",
    )
    hub.with_name(f"{hub.name}.sha256").write_text(f"{digest}  {hub.name}\n", encoding="utf-8")
    target = tmp_path / "dir\u2028name" / "staging.db"
    result = fleet_hub_engine.ensure_schema_with_rust(target, env={"BRIGADE_HUB_BINARY": str(hub)})
    assert result is not None
    assert result["ok"] is True
    assert "\u2028" in result["db"]
