"""Real Rust + Kani acceptance test for the Proof Engineering slice.

Skipped cleanly when cargo-kani is not installed (for example in the fast
unit-test gate). CI runs it in the path-filtered proof-kani-acceptance job.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from brigade import cli

FIXTURE = Path(__file__).parent / "fixtures" / "proof" / "kani-ledger"


def _run(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _version(text: str) -> str:
    match = re.search(r"(\d+\.\d+(?:\.\d+)?)", text)
    assert match, f"could not parse version from {text!r}"
    return match.group(1)


def _real_home() -> Path:
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, OSError):
        return Path.home()


def _kani_home() -> Path | None:
    configured = os.environ.get("KANI_HOME")
    if configured and Path(configured).is_dir():
        return Path(configured)
    current = Path.home() / ".kani"
    if current.is_dir():
        return current
    real = _real_home() / ".kani"
    return real if real.is_dir() else None


def _kani_env() -> dict[str, str]:
    env = dict(os.environ)
    home = _kani_home()
    if home is not None:
        env["KANI_HOME"] = str(home)
    return env


def _kani_version(root: Path) -> str | None:
    if shutil.which("cargo") is None:
        return None
    try:
        result = subprocess.run(
            ["cargo", "kani", "--version"],
            cwd=root,
            env=_kani_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() or result.stderr.strip()


def _rustc_env() -> dict[str, str]:
    env = dict(os.environ)
    rustup = env.get("RUSTUP_HOME")
    if not rustup:
        candidate = _real_home() / ".rustup"
        if candidate.is_dir():
            env["RUSTUP_HOME"] = str(candidate)
    return env


def _rustc_version(root: Path) -> str:
    result = subprocess.run(
        ["rustc", "--version"],
        cwd=root,
        env=_rustc_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return _version(result.stdout)


def _prepare_repo(tmp_path: Path) -> Path:
    root = tmp_path / "ledger"
    shutil.copytree(FIXTURE, root)
    kani_text = _kani_version(root)
    assert kani_text is not None
    pinned = _version(kani_text)
    rust_version = _rustc_version(root)
    policy_path = root / ".brigade" / "proof-policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    policy["checker"]["pinned_version"] = pinned
    policy["checker"]["rust_toolchain_version"] = rust_version
    policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _run(root, "init", "-q")
    _run(root, "checkout", "-q", "-b", "main")
    _run(root, "config", "user.email", "dev@example.invalid")
    _run(root, "config", "user.name", "Dev")
    _run(root, "add", "-A")
    _run(root, "commit", "-q", "-m", "base")
    _run(root, "checkout", "-q", "-b", "feature")
    return root


def _require_kani(monkeypatch: pytest.MonkeyPatch) -> None:
    if _kani_version(FIXTURE) is None:
        pytest.skip("cargo kani is not installed; proof-kani-acceptance CI job covers real fixture")
    home = _kani_home()
    if home is not None:
        monkeypatch.setenv("KANI_HOME", str(home))
    rustup = os.environ.get("RUSTUP_HOME") or str(_real_home() / ".rustup")
    if Path(rustup).is_dir():
        monkeypatch.setenv("RUSTUP_HOME", rustup)


def test_real_kani_proved_gate_and_security_matrix(tmp_path, capsys, monkeypatch):
    _require_kani(monkeypatch)
    root = _prepare_repo(tmp_path)
    assert cli.main(["proof", "check", "balance_never_underflows", "--target", str(root)]) == 0
    capsys.readouterr()
    assert cli.main(["receipts", "verify", "--target", str(root)]) == 0
    capsys.readouterr()
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main"]) == 0
    capsys.readouterr()

    # Break the implementation, prove the real checker fails it, then fix and
    # get a fresh PROVED receipt.
    ledger = root / "src" / "ledger.rs"
    original = ledger.read_text(encoding="utf-8")
    ledger.write_text(
        "pub fn transfer(balance: u64, amount: u64) -> u64 {\n"
        "    if amount > 0 { balance } else { balance - amount }\n"
        "}\n",
        encoding="utf-8",
    )
    time.sleep(1.1)
    assert cli.main(["proof", "check", "balance_never_underflows", "--target", str(root)]) == 1
    capsys.readouterr()
    ledger.write_text(original, encoding="utf-8")
    time.sleep(1.1)
    assert cli.main(["proof", "check", "balance_never_underflows", "--target", str(root)]) == 0
    capsys.readouterr()
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main"]) == 0
    capsys.readouterr()

    # Real isolated sanity checks: baseline reachability, false control, and
    # body-break mutation must all pass, and the sanity receipt must not shadow
    # the fresh PROVED check receipt for the gate.
    assert cli.main(["proof", "sanity", "balance_never_underflows", "--target", str(root)]) == 0
    sanity_out = capsys.readouterr().out
    assert "STATUS: SANITY_PASS" in sanity_out
    assert "reachability: pass" in sanity_out
    assert "false_control: pass" in sanity_out
    assert "body_break: pass" in sanity_out
    assert cli.main(["receipts", "verify", "--target", str(root)]) == 0
    capsys.readouterr()
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main"]) == 0
    capsys.readouterr()

    # Commit a locked harness edit on the feature branch; gate must catch it
    # against main even though the worktree is clean.
    proof = root / "src" / "kani_proofs.rs"
    proof.write_text(proof.read_text(encoding="utf-8") + "// tampered\n", encoding="utf-8")
    _run(root, "add", "-A")
    _run(root, "commit", "-q", "-m", "tamper harness")
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main"]) == 1
    output = capsys.readouterr().out
    assert "spec_lock_violation" in output or "policy_lock_violation" in output
