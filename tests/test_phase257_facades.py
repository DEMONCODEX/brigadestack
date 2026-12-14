"""Characterize Phase 257 command-family facades."""

from __future__ import annotations

import importlib
import json
import os
import pkgutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

FACADES = (
    "brigade.daily_cmd",
    "brigade.center_cmd",
    "brigade.security_cmd",
    "brigade.handoff_cmd",
    "brigade.release_cmd",
    "brigade.work_cmd.session",
    "brigade.cli.work",
)


def _discovered_modules(facade_name: str) -> list[str]:
    """Module names physically present in a facade package."""
    facade = importlib.import_module(facade_name)
    return sorted(info.name for info in pkgutil.iter_modules(facade.__path__))


def _facade_module_names(facade_name: str) -> tuple[str, ...]:
    """Alias-aware module names the facade re-exports (its discovery source)."""
    facade = importlib.import_module(facade_name)
    names = getattr(facade, "_MODULE_NAMES", ())
    assert names, facade_name
    return tuple(names)


@pytest.mark.parametrize("facade_name", FACADES)
def test_phase257_facades_export_original_top_level_symbols(facade_name):
    # Every symbol defined by a re-exported submodule must be reachable on
    # the facade (discovered from the submodules, not a transcribed list).
    facade = importlib.import_module(facade_name)
    exported: set[str] = set()
    for module_name in _facade_module_names(facade_name):
        module = importlib.import_module(f"{facade_name}.{module_name}")
        exported.update(name for name in vars(module) if not name.startswith("__"))
    missing = [name for name in sorted(exported) if not hasattr(facade, name)]
    assert missing == [], facade_name


@pytest.mark.parametrize("facade_name", FACADES)
def test_phase257_family_submodules_importable(facade_name):
    # Both physically discovered modules and facade alias modules import.
    for module_name in [*_discovered_modules(facade_name), *_facade_module_names(facade_name)]:
        module = importlib.import_module(f"{facade_name}.{module_name}")
        assert module.__name__.startswith(facade_name)


@pytest.mark.parametrize(
    "module_name",
    [
        "brigade.cli.work.register",
        "brigade.cli.work.dispatch",
        "brigade.daily_cmd.telemetry",
        "brigade.daily_cmd.closeout",
        "brigade.center_cmd.schema",
        "brigade.center_cmd.report_review",
        "brigade.security_cmd.template_audit",
        "brigade.handoff_cmd.inspect",
        "brigade.handoff_cmd.migrate",
        "brigade.handoff_cmd.issues",
        "brigade.release_cmd.candidate_audit",
        "brigade.release_cmd.schema",
        "brigade.work_cmd.session.brief",
        "brigade.work_cmd.session.tasks",
    ],
)
def test_phase257_normal_dotted_imports_bind_modules(module_name):
    namespace: dict[str, object] = {}
    exec(f"import {module_name} as imported_module", namespace)
    assert isinstance(namespace["imported_module"], ModuleType), module_name


@pytest.mark.parametrize(
    ("facade_name", "callable_name", "target_module_name"),
    [
        ("brigade.cli.work", "register", "brigade.cli.work.registration"),
        ("brigade.cli.work", "dispatch", "brigade.cli.work.dispatching"),
        ("brigade.daily_cmd", "telemetry", "brigade.daily_cmd.telemetry_ops"),
        ("brigade.daily_cmd", "closeout", "brigade.daily_cmd.closeout_ops"),
        ("brigade.center_cmd", "report_review", "brigade.center_cmd.report_review_ops"),
        ("brigade.security_cmd", "template_audit", "brigade.security_cmd.template_audit_ops"),
        ("brigade.handoff_cmd", "inspect", "brigade.handoff_cmd.inspect_ops"),
        ("brigade.handoff_cmd", "migrate", "brigade.handoff_cmd.migrate_ops"),
        ("brigade.handoff_cmd", "issues", "brigade.handoff_cmd.issue_ops"),
        ("brigade.release_cmd", "candidate_audit", "brigade.release_cmd.candidate_audit_ops"),
        ("brigade.work_cmd.session", "brief", "brigade.work_cmd.session.briefing"),
        ("brigade.work_cmd.session", "tasks", "brigade.work_cmd.session.task_ops"),
    ],
)
def test_phase257_alias_modules_preserve_callable_facade_exports(
    monkeypatch, facade_name, callable_name, target_module_name
):
    exec(f"import {facade_name}.{callable_name}")
    facade = importlib.import_module(facade_name)
    target = importlib.import_module(target_module_name)
    exported = getattr(facade, callable_name)

    def replacement(*args, **kwargs):
        return ("called", args, kwargs)

    monkeypatch.setattr(target, callable_name, replacement)
    assert isinstance(exported, ModuleType)
    assert exported("value", flag=True) == ("called", ("value",), {"flag": True})


@pytest.mark.parametrize(
    ("facade_name", "name", "module_name"),
    [
        ("brigade.daily_cmd", "_safe_text", "config"),
        ("brigade.center_cmd", "_parse_time", "schema_ops"),
        ("brigade.security_cmd", "config_path", "config"),
        ("brigade.handoff_cmd", "_short", "sources"),
        ("brigade.release_cmd", "_git_value", "paths"),
        ("brigade.work_cmd.session", "_suggested_command", "briefing"),
        ("brigade.cli.work", "dispatch", "dispatching"),
    ],
)
def test_phase257_facade_monkeypatch_reaches_submodule(monkeypatch, facade_name, name, module_name):
    sentinel = object()
    facade = importlib.import_module(facade_name)
    module = importlib.import_module(f"{facade_name}.{module_name}")
    monkeypatch.setattr(facade, name, sentinel)
    assert getattr(module, name) is sentinel


def test_phase257_production_family_files_stay_under_2000_lines():
    files = []
    for facade_name in FACADES:
        facade = importlib.import_module(facade_name)
        files.extend(sorted(Path(facade.__path__[0]).glob("*.py")))
    oversized = {
        str(path): len(lines)
        for path in files
        if path.is_file() and len((lines := path.read_text(encoding="utf-8").splitlines())) > 2000
    }
    assert oversized == {}


def _fresh_process_env(tmp_path):
    """Hermetic child env; Windows needs USERPROFILE and a few system vars."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "BRIGADE_EXTRAS": "1",
        "HOME": str(tmp_path / "home"),
        "USERPROFILE": str(tmp_path / "home"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC"):
        if key in os.environ:
            env[key] = os.environ[key]
    for key in ("HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        Path(env[key]).mkdir()
    return env


@pytest.mark.parametrize(
    ("command", "json_key", "plain_text"),
    [
        ("center", "schemas", "center schema manifest"),
        ("release", "manifest_version", "release schema manifest"),
    ],
)
@pytest.mark.parametrize("json_flag", [True, False])
def test_schema_runs_in_a_fresh_cli_process(tmp_path, command, json_key, plain_text, json_flag):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    env = _fresh_process_env(tmp_path)
    cmd = [sys.executable, "-m", "brigade", command, "schema"]
    if json_flag:
        cmd.append("--json")
    result = subprocess.run(
        cmd,
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stderr
    if json_flag:
        assert json.loads(result.stdout)[json_key]
    else:
        assert plain_text in result.stdout
