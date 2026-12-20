"""Command preflight for ``brigade work verify``.

Raw ``--command`` strings are split with platform-aware shlex rules, checked
against the shell/remote executable policy, and turned into an execution argv
(including Windows script hosting). ``--argv-json`` commands skip the shell
heuristic because they arrive pre-split.

These helpers are shared by the work-verify run path and its tests. The Rust
engine remains authoritative for execution, timeouts, and verdicts; this
module only validates and translates the argv Python hands it.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from pathlib import Path

from . import constants
from ..verify_command import split_verify_command


def _verification_is_windows() -> bool:
    """True on Windows; patchable in tests without mutating the shared os module."""
    return os.name == "nt"


def _verification_shell_meta_re() -> re.Pattern[str]:
    """Shell-metacharacter guard for raw ``--command`` parsing.

    Uses the same pattern as ``constants.SCANNER_SHELL_META_RE`` on every platform.
    After shlex splitting, literal backslashes in argv tokens (regex escapes, Windows
    paths, Python ``-c`` strings) are ordinary characters and must not be rejected.
    """
    return constants.SCANNER_SHELL_META_RE


def _verification_split_command(command: str) -> list[str]:
    """Split a raw ``--command`` string with platform-aware shlex rules."""
    return split_verify_command(command, windows=_verification_is_windows())


def _high_risk_command_message(executable: str) -> str:
    """Rejection message for a shell/remote executable used as a verify command.

    Mirrors the shell-metacharacter branch by naming the remedy: verify runs the
    command directly with no shell, so a shell interpreter is never a valid
    executable. ``--argv-json`` is deliberately not suggested here because that
    path applies the same high-risk block, so the fix is a resolvable non-shell
    executable invoked by its path. Advice is platform-aware: POSIX CreateProcess
    honors shebang +x scripts; Windows needs an explicit host (.ps1/.cmd) or a
    shebang'd script path that verify rewrites to the interpreter.
    """
    if _verification_is_windows():
        remedy = (
            "python script.py, a .ps1/.cmd run by its path like .\\scripts\\check.ps1, "
            "or a shebang'd script path like ./scripts/check.sh"
        )
    else:
        remedy = "an executable script run by its path like ./scripts/check.sh"
    return (
        f"high-risk verification command: {executable} "
        f"(verify runs with no shell; use a resolvable executable, e.g. {remedy})"
    )


def _missing_python_interpreter_message() -> str:
    return "verification command interpreter python was not found on PATH; use available interpreter python3 instead"


def _unresolvable_command_message(executable: str) -> str:
    return f"verification command is not resolvable: {executable}"


def _verify_token_is_path(token: str) -> bool:
    """True when *token* should be resolved relative to --target, not via PATH."""
    if "/" in token or (_verification_is_windows() and ("\\" in token or (len(token) >= 2 and token[1] == ":"))):
        return True
    return False


def _shebang_interpreter_token(shebang_line: str) -> str | None:
    """Return the interpreter program token from a shebang line.

    Platform-independent pure parser used by Windows script launching and tests.
    ``#!/usr/bin/env bash`` -> ``bash``; ``#!/bin/sh`` -> ``/bin/sh``.
    """
    line = shebang_line.strip()
    if not line.startswith("#!"):
        return None
    line = line[2:].lstrip()
    if not line:
        return None
    try:
        parts = shlex.split(line, posix=True)
    except ValueError:
        parts = line.split()
    if not parts:
        return None
    if Path(parts[0]).name == "env":
        for part in parts[1:]:
            if not part.startswith("-"):
                return part
        return None
    return parts[0]


def _read_script_shebang_token(script: Path) -> str | None:
    try:
        with script.open("rb") as handle:
            first = handle.readline(512)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    return _shebang_interpreter_token(first.decode("utf-8", errors="replace"))


def _is_wsl_bash(path: str) -> bool:
    normalized = path.replace("/", "\\").lower()
    return normalized.endswith("\\system32\\bash.exe") or "\\windowsapps\\bash.exe" in normalized


def _windows_git_shell_candidates(name: str) -> list[Path]:
    """Likely Git-for-Windows locations for bash/sh (prefer over WSL bash.exe)."""
    roots: list[Path] = []
    for key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        value = os.environ.get(key)
        if value:
            roots.append(Path(value) / "Git")
    roots.append(Path(r"C:\Program Files\Git"))
    roots.append(Path(r"C:\Program Files (x86)\Git"))
    exe = f"{name}.exe"
    out: list[Path] = []
    for root in roots:
        out.extend(
            (
                root / "bin" / exe,
                root / "usr" / "bin" / exe,
            )
        )
    return out


def _windows_resolve_interpreter(token: str) -> str | None:
    """Resolve a shebang interpreter token to a Windows executable path."""
    candidate = Path(token)
    if candidate.is_file():
        return str(candidate)
    name = candidate.name
    if name.lower().endswith(".exe"):
        name = name[:-4]
    if name in {"bash", "sh"}:
        for path in _windows_git_shell_candidates(name):
            if path.is_file():
                return str(path)
    found = shutil.which(name)
    if found and not (name in {"bash", "sh"} and _is_wsl_bash(found)):
        return found
    if name in {"bash", "sh"}:
        # Last resort: whatever which found (may be WSL).
        return found
    return shutil.which(token)


def _windows_native_script_host(script: Path) -> list[str] | None:
    """Return argv prefix for .ps1/.cmd/.bat via their native hosts, or None."""
    suffix = script.suffix.lower()
    if suffix == ".ps1":
        host = shutil.which("pwsh") or shutil.which("powershell")
        if host is None:
            return None
        return [host, "-NoProfile", "-File", str(script)]
    if suffix in {".cmd", ".bat"}:
        comspec = os.environ.get("ComSpec") or shutil.which("cmd")
        if comspec is None:
            return None
        return [comspec, "/c", str(script)]
    return None


def _windows_script_execution_argv(script: Path, script_args: list[str]) -> list[str] | None:
    """Rewrite a script path into an explicitly hosted argv on Windows.

    CreateProcess does not honor shebang; without this rewrite, ``./scripts/check.sh``
    fails with WinError 193 / exit 127 even though the high-risk guard recommended it.
    """
    native = _windows_native_script_host(script)
    if native is not None:
        return native + list(script_args)
    token = _read_script_shebang_token(script)
    if token is None:
        return None
    interpreter = _windows_resolve_interpreter(token)
    if interpreter is None:
        return None
    return [interpreter, str(script), *script_args]


def _verify_parse_command(command: str, target: Path) -> tuple[list[str] | None, dict[str, str], str | None]:
    try:
        parts = _verification_split_command(command)
    except ValueError as exc:
        return None, {}, f"invalid command: {exc}"
    if not parts:
        return None, {}, "empty command"
    env: dict[str, str] = {}
    argv = list(parts)
    while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
        key, value = argv.pop(0).split("=", 1)
        env[key] = value
    if not argv:
        return None, env, "command contains only environment assignments"
    executable = constants.policy_blocked_name(argv)
    if executable is not None:
        return None, env, _high_risk_command_message(executable)
    if any(_verification_shell_meta_re().search(part) for part in argv):
        return (
            None,
            env,
            (
                "high-risk verification command contains shell metacharacters "
                "(use --argv-json to pass a pre-parsed argv list instead)"
            ),
        )
    if _verify_token_is_path(argv[0]):
        executable_path = Path(argv[0]).expanduser()
        if not executable_path.is_absolute():
            executable_path = target / executable_path
        if not executable_path.exists():
            return None, env, _unresolvable_command_message(argv[0])
    else:
        path_override = env.get("PATH")
        if shutil.which(argv[0], path=path_override) is None:
            if argv[0] == "python" and shutil.which("python3", path=path_override) is not None:
                return None, env, _missing_python_interpreter_message()
            return None, env, _unresolvable_command_message(argv[0])
    return argv, env, None


def _verify_parse_argv(argv: list[str], target: Path) -> tuple[list[str] | None, dict[str, str], str | None]:
    """Resolve a pre-parsed verification argv (e.g. from --argv-json).

    The argv arrived pre-split (no shlex/shell parsing happens on it), so the
    shell-metacharacter heuristic in ``_verify_parse_command`` does not apply:
    there is no shell involved and no ambiguity for it to guard against.
    """
    if not argv:
        return None, {}, "empty command"
    if any("\x00" in arg for arg in argv):
        return None, {}, "verification command contains NUL characters"
    executable = constants.policy_blocked_name(argv)
    if executable is not None:
        return None, {}, _high_risk_command_message(executable)
    if _verify_token_is_path(argv[0]):
        executable_path = Path(argv[0]).expanduser()
        if not executable_path.is_absolute():
            executable_path = target / executable_path
        if not executable_path.exists():
            return None, {}, _unresolvable_command_message(argv[0])
    elif shutil.which(argv[0]) is None:
        if argv[0] == "python" and shutil.which("python3") is not None:
            return None, {}, _missing_python_interpreter_message()
        return None, {}, _unresolvable_command_message(argv[0])
    return list(argv), {}, None


def _verify_execution_argv(argv: list[str], target: Path) -> list[str]:
    execution_argv = list(argv)
    if not _verify_token_is_path(execution_argv[0]):
        return execution_argv
    executable_path = Path(execution_argv[0]).expanduser()
    if not executable_path.is_absolute():
        executable_path = target / executable_path
    execution_argv[0] = str(executable_path)
    if _verification_is_windows():
        hosted = _windows_script_execution_argv(executable_path, execution_argv[1:])
        if hosted is not None:
            return hosted
    return execution_argv
