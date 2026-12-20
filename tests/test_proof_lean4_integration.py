"""Real Lean 4 end-to-end acceptance tests (skipped cleanly when lake/lean absent)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from brigade.cli import main as brigade_main
from brigade.proof import receipt

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "proof" / "lean4-ledger"

HAS_LEAN = shutil.which("lean") is not None and shutil.which("lake") is not None

pytestmark = pytest.mark.skipif(not HAS_LEAN, reason="lean/lake toolchain not installed")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _copy_fixture_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "lean4-ledger"
    shutil.copytree(FIXTURE_DIR, repo)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial lean4 fixture")
    _git(repo, "checkout", "-b", "feature/acceptance")
    return repo


def test_real_lean4_check_verify_and_gate(tmp_path, capsys):
    repo = _copy_fixture_repo(tmp_path)

    rc = brigade_main(["proof", "check", "ledger_conservation", "--target", str(repo), "--clean", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["status"] == "PROVED"
    run_id = out["results"][0]["run_id"]

    doc = receipt.load_receipt(repo, run_id)
    assert doc["status"] == "PROVED"
    assert "audit.lean" in doc["digests"]["logs"]

    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc == 0
    gate = json.loads(capsys.readouterr().out)
    assert gate["status"] == "PASS"


@pytest.mark.parametrize(
    ("name", "proof_source", "expected_code"),
    [
        (
            "sorry",
            "import Specs.Ledger\nnamespace Ledger\ntheorem transfer_preserves_total (s : State) (amount : Nat) :\n"
            "    total (transfer s amount) = total s := by\n  sorry\nend Ledger\n",
            "disallowed_axiom: sorryAx",
        ),
        (
            "macro_sorry",
            'import Specs.Ledger\nmacro "cheat" : tactic => `(tactic| sorry)\nnamespace Ledger\n'
            "theorem transfer_preserves_total (s : State) (amount : Nat) :\n"
            "    total (transfer s amount) = total s := by\n  cheat\nend Ledger\n",
            "disallowed_axiom: sorryAx",
        ),
        (
            "native_decide",
            "import Specs.Ledger\nnamespace Ledger\n"
            "theorem transfer_preserves_total (s : State) (amount : Nat) :\n"
            "    total (transfer s amount) = total s := by\n"
            "  have h : (1 == 1) = true := by native_decide\n"
            "  have _ := h\n"
            "  unfold transfer total\n"
            "  by_cases h' : amount <= s.sender\n"
            "  · simp [h']\n"
            "    omega\n"
            "  · simp [h']\n"
            "end Ledger\n",
            "disallowed_axiom: Lean.ofReduceBool",
        ),
        (
            "unlisted_axiom",
            "import Specs.Ledger\nnamespace Ledger\naxiom magic : ∀ (s : State) (amount : Nat), total (transfer s amount) = total s\n"
            "theorem transfer_preserves_total (s : State) (amount : Nat) :\n"
            "    total (transfer s amount) = total s := magic s amount\nend Ledger\n",
            "disallowed_axiom: Ledger.magic",
        ),
        (
            "type_drift",
            "import Specs.Ledger\nnamespace Ledger\ntheorem transfer_preserves_total (s : State) (amount : Nat) :\n"
            "    True := trivial\nend Ledger\n",
            "declaration_type_digest_mismatch: Ledger.transfer_preserves_total",
        ),
    ],
)
def test_real_lean4_negative_security_cases(tmp_path, capsys, name, proof_source, expected_code):
    repo = _copy_fixture_repo(tmp_path)
    (repo / "Proofs" / "Conservation.lean").write_text(proof_source, encoding="utf-8")
    _git(repo, "add", "Proofs/Conservation.lean")
    _git(repo, "commit", "-m", f"negative case {name}")

    rc = brigade_main(["proof", "check", "ledger_conservation", "--target", str(repo), "--clean", "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["status"] == "POLICY_VIOLATION"
    violations = out["results"][0]["policy_violations"]
    assert any(expected_code in v for v in violations), violations

    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc == 1
