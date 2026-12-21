"""Tests for proof gate markdown summaries and CI workflow installation."""

from __future__ import annotations

import io
import json
from pathlib import Path
import textwrap
from typing import Any

import pytest

from brigade.proof import summary


def _report(**overrides: Any) -> dict[str, Any]:
    report: dict[str, Any] = {
        "target": "/repo",
        "trust_boundary": "bounded_code",
        "trust_boundary_note": "Bounded Kani check of ledger arithmetic; inputs constrained by harness assumptions.",
        "checker": {
            "name": "kani",
            "pinned_version": "0.61.0",
            "rust_toolchain_version": "1.86.0",
            "solver": "cadical",
        },
        "policy_base": "origin/main",
        "status": "FAIL",
        "failures": ["missing_receipt: t1", "dirty_worktree: src/lib.rs"],
        "targets": [
            {
                "target_id": "t1",
                "status": "UNPROVED",
                "fresh": False,
                "stale_fields": ["impl_digest"],
                "cache_mode": "incremental",
                "harness_result": "failed",
                "unwinding_assertions_enabled": True,
                "assertion_reach_checks_enabled": False,
                "observed_bounds": [
                    {
                        "source": "attribute",
                        "value": 6,
                        "auto_unwind": False,
                        "location": "proofs/balance.rs:3",
                        "allowed": True,
                    }
                ],
                "observed_stubs": [
                    {
                        "kind": "stub",
                        "original": "crate::db",
                        "replacement": "crate::fake_db",
                        "location": "proofs/balance.rs:7",
                        "allowed": True,
                    }
                ],
                "observed_assumptions": [
                    {
                        "kind": "kani::assume",
                        "expression": "amount <= balance",
                        "location": "proofs/balance.rs:5",
                        "allowed": True,
                    }
                ],
                "observed_axioms": ["axiom_one"],
            }
        ],
    }
    report.update(overrides)
    return report


def test_render_gate_markdown_is_polished_and_repr_free() -> None:
    text = summary.render_gate_markdown(_report())

    # Never leak raw Python dict/list reprs into the summary.
    assert "{'" not in text
    assert "['" not in text
    assert "True" not in text
    assert "False" not in text
    assert "None" not in text

    # Trust boundary and note lead, before the target table.
    table_at = text.index("| Target |")
    assert text.index("**Trust Boundary:** `bounded_code`") < table_at
    assert text.index("**Trust Boundary Note:**") < table_at
    assert text.index("**Checker:**") < table_at
    assert text.index("**Policy Base:** `origin/main`") < table_at
    assert "`kani`" in text
    assert "pinned `0.61.0`" in text
    assert "Rust `1.86.0`" in text
    assert "solver `cadical`" in text

    # Per-target columns and human-readable evidence.
    assert "| t1 | UNPROVED | no (impl_digest) | incremental | failed | yes | no |" in text
    assert "unwind 6 [attribute] at proofs/balance.rs:3" in text
    assert "stub(crate::db -> crate::fake_db) at proofs/balance.rs:7" in text
    assert "kani::assume(amount <= balance) at proofs/balance.rs:5" in text
    assert "axioms: axiom_one" in text


def test_render_gate_markdown_renders_failures_with_repro() -> None:
    text = summary.render_gate_markdown(_report())

    assert "### Failures" in text
    assert "- missing_receipt: t1 (repro: `brigade proof check t1 --target .`)" in text
    assert "- dirty_worktree: src/lib.rs" in text
    assert "brigade proof gate --target . --verify-fresh --format markdown" in text


def test_render_gate_markdown_escapes_table_cells() -> None:
    text = summary.render_gate_markdown(_report(targets=[{"target_id": "t|1", "status": "PROVED"}]))

    assert "t\\|1" in text


def test_render_gate_markdown_handles_minimal_and_empty_reports() -> None:
    text = summary.render_gate_markdown({})

    assert text.startswith("## Proof Gate\n")
    assert "**Trust Boundary:** `unknown`" in text
    assert "_not recorded_" in text
    assert "| _none_ |" in text
    assert "### Failures" not in text


def test_write_gate_summary_writes_failure_report(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "proof-summary.md"

    written = summary.write_gate_summary(path, _report())

    assert written == path
    assert path.read_text(encoding="utf-8") == summary.render_gate_markdown(_report())
    assert [entry.name for entry in path.parent.iterdir()] == ["proof-summary.md"]


def test_install_gate_workflow_creates_workflow(tmp_path: Path) -> None:
    result = summary.install_gate_workflow(tmp_path)

    destination = tmp_path / ".github" / "workflows" / "proof-gate.yml"
    assert result["status"] == "created"
    assert result["written"] is True
    assert result["path"] == str(destination)
    assert destination.read_text(encoding="utf-8") == summary.render_gate_workflow()


def test_install_gate_workflow_refuses_overwrite_without_force(tmp_path: Path) -> None:
    destination = tmp_path / ".github" / "workflows" / "proof-gate.yml"
    summary.install_gate_workflow(tmp_path)
    destination.write_text("local edit\n", encoding="utf-8")

    refused = summary.install_gate_workflow(tmp_path)

    assert refused["status"] == "exists"
    assert refused["written"] is False
    assert destination.read_text(encoding="utf-8") == "local edit\n"

    forced = summary.install_gate_workflow(tmp_path, force=True)

    assert forced["status"] == "overwritten"
    assert forced["written"] is True
    assert destination.read_text(encoding="utf-8") == summary.render_gate_workflow()


def test_install_gate_workflow_supports_out_and_enforces_containment(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    inside = summary.install_gate_workflow(target, out="ci/proof-gate.yml")

    assert inside["status"] == "created"
    assert inside["path"] == str(target / "ci" / "proof-gate.yml")

    with pytest.raises(ValueError, match="outside target"):
        summary.install_gate_workflow(target, out=tmp_path / "escape.yml")
    with pytest.raises(ValueError, match="outside target"):
        summary.install_gate_workflow(target, out="../escape.yml")
    with pytest.raises(ValueError, match="not a directory"):
        summary.install_gate_workflow(tmp_path / "missing")


def test_gate_workflow_template_is_safe() -> None:
    text = summary.render_gate_workflow()

    assert "pull_request_target" not in text
    assert "on:\n  pull_request:\n    types: [opened, synchronize, reopened, labeled, unlabeled]\n" in text
    assert "permissions:\n  contents: read\n" in text
    assert "contents: write" not in text
    assert "pull-requests: write" not in text

    # Full history so the policy lock can compare against the base ref.
    assert "fetch-depth: 0" in text
    assert "actions/checkout@v7" in text
    assert "actions/setup-python@v6" in text
    assert 'python-version: "3.12"' in text
    assert "pip install -e '.[dev]'" in text

    # Base ref travels through an environment variable, never a run: expression.
    assert "BASE_REF: ${{ github.base_ref }}" in text
    assert '--policy-base "origin/${BASE_REF}"' in text
    assert "${{ github.base_ref }}" not in text.split("run:")[1]
    assert "--verify-fresh" in text
    assert "--format markdown" in text
    assert '--summary-out "$GITHUB_STEP_SUMMARY"' in text

    # Cache hygiene: registry/git and Kani only, never the Cargo target tree.
    assert "~/.cargo/registry" in text
    assert "~/.cargo/git" in text
    assert "~/.kani" in text
    assert "target/" not in text

    # Receipts and logs survive a failing gate.
    assert "if: always()" in text
    assert "brigade receipts verify --target ." in text
    assert "actions/upload-artifact@v4" in text
    assert ".brigade/proof/runs/" in text
    assert "--allow-bootstrap" in text
    assert 'git cat-file -e "origin/${BASE_REF}:.brigade/proof-policy.json"' in text

    # Re-pin approval is bound to a fresh maintainer-labeled event on this head,
    # and unrelated label changes preserve only a head-bound, live approval.
    assert "contains(github.event.pull_request.labels" not in text
    assert "issues: read" in text
    assert "pull-requests: read" in text
    assert "EVENT_ACTION: ${{ github.event.action }}" in text
    assert "EVENT_LABEL: ${{ github.event.label.name }}" in text
    assert "EVENT_ACTOR: ${{ github.event.sender.login }}" in text
    assert "PR_NUMBER: ${{ github.event.pull_request.number }}" in text
    assert "HEAD_SHA: ${{ github.event.pull_request.head.sha }}" in text
    assert 'if action == "labeled" and label == LABEL:' in text
    assert 'if action not in ("labeled", "unlabeled") or label == LABEL:' in text
    assert "last_committed != head_sha or approval_actor is None" in text
    assert 'role_name") in ("admin", "maintain")' in text
    assert "/collaborators/" in text
    assert "REPIN_APPROVED: ${{ steps.repin.outputs.approved }}" in text
    assert 'REPIN_FLAG="--allow-repin"' in text


HEAD_SHA = "a" * 40
APPROVAL_TIMELINE = [
    {"event": "committed", "sha": HEAD_SHA},
    {
        "event": "labeled",
        "label": {"name": "proof-repin-approved"},
        "actor": {"login": "reviewer"},
    },
]


def _run_repin_approval_check(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    action: str,
    label: str = "",
    actor: str = "reviewer",
    permission: dict[str, str] | None = None,
    labels: list[dict[str, str]] | None = None,
    timeline: list[dict[str, Any]] | None = None,
) -> bool:
    workflow = summary.render_gate_workflow()
    step = workflow.split("- name: Check re-pin approval", 1)[1]
    body = step.split("python - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
    script = textwrap.dedent(body)
    output = tmp_path / "github-output.txt"
    for key, value in {
        "EVENT_ACTION": action,
        "EVENT_LABEL": label,
        "EVENT_ACTOR": actor,
        "PR_NUMBER": "3678",
        "HEAD_SHA": HEAD_SHA,
        "REPOSITORY": "example/project",
        "GH_TOKEN": "token",
        "GITHUB_OUTPUT": str(output),
    }.items():
        monkeypatch.setenv(key, value)

    labels_url = "https://api.github.com/repos/example/project/issues/3678/labels?per_page=100"
    timeline_url = "https://api.github.com/repos/example/project/issues/3678/timeline?per_page=100&page=1"

    def urlopen(request: Any, timeout: int = 30) -> io.BytesIO:
        assert timeout == 30
        url = request.full_url
        if url.startswith("https://api.github.com/repos/example/project/collaborators/"):
            assert url.endswith("/permission")
            if permission is None:
                raise OSError("api unavailable")
            return io.BytesIO(json.dumps(permission).encode("utf-8"))
        if url == labels_url:
            if labels is None:
                raise OSError("api unavailable")
            return io.BytesIO(json.dumps(labels).encode("utf-8"))
        if url == timeline_url:
            if timeline is None:
                raise OSError("api unavailable")
            return io.BytesIO(json.dumps(timeline).encode("utf-8"))
        raise AssertionError(url)

    monkeypatch.setattr("urllib.request.urlopen", urlopen)
    try:
        exec(compile(script, "proof-gate-repin-check", "exec"), {"__name__": "__main__"})
    except SystemExit as exc:
        assert exc.code == 0
    result = output.read_text(encoding="utf-8")
    assert result in ("approved=true\n", "approved=false\n")
    return result == "approved=true\n"


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"action": "synchronize"}, False),
        ({"action": "unlabeled", "label": "proof-repin-approved"}, False),
        (
            {"action": "labeled", "label": "proof-repin-approved", "permission": {"role_name": "admin"}},
            True,
        ),
        (
            {
                "action": "labeled",
                "label": "proof-repin-approved",
                "permission": {"role_name": "maintain", "permission": "write"},
            },
            True,
        ),
        (
            {
                "action": "labeled",
                "label": "proof-repin-approved",
                "permission": {"role_name": "triage", "permission": "read"},
            },
            False,
        ),
        (
            {
                "action": "labeled",
                "label": "proof-repin-approved",
                "permission": {"role_name": "write", "permission": "write"},
            },
            False,
        ),
        ({"action": "labeled", "label": "proof-repin-approved"}, False),
        # Unrelated label events on the same head preserve a live maintainer approval.
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "actor": "labeler",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": APPROVAL_TIMELINE,
                "permission": {"role_name": "admin"},
            },
            True,
        ),
        (
            {
                "action": "unlabeled",
                "label": "workflow-change-approved",
                "actor": "github-actions[bot]",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": APPROVAL_TIMELINE,
                "permission": {"role_name": "maintain"},
            },
            True,
        ),
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "labels": [],
                "timeline": APPROVAL_TIMELINE,
                "permission": {"role_name": "admin"},
            },
            False,
        ),
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": [APPROVAL_TIMELINE[1], {"event": "committed", "sha": HEAD_SHA}],
                "permission": {"role_name": "admin"},
            },
            False,
        ),
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": [
                    {"event": "committed", "sha": HEAD_SHA},
                    {
                        "event": "labeled",
                        "label": {"name": "proof-repin-approved"},
                        "actor": {"login": "triage-user"},
                    },
                ],
                "permission": {"role_name": "triage", "permission": "read"},
            },
            False,
        ),
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": [
                    *APPROVAL_TIMELINE,
                    {"event": "unlabeled", "label": {"name": "proof-repin-approved"}},
                ],
                "permission": {"role_name": "admin"},
            },
            False,
        ),
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": None,
                "permission": {"role_name": "admin"},
            },
            False,
        ),
        (
            {
                "action": "labeled",
                "label": "workflow-change-approved",
                "labels": [{"name": "proof-repin-approved"}],
                "timeline": [{"event": "committed", "sha": "b" * 40}],
                "permission": {"role_name": "admin"},
            },
            False,
        ),
    ],
)
def test_repin_approval_binds_to_head_and_preserves_on_unrelated_labels(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    kwargs: dict[str, Any],
    expected: bool,
) -> None:
    assert _run_repin_approval_check(monkeypatch, tmp_path, **kwargs) is expected


def test_render_gate_markdown_surfaces_bootstrap_repin_and_audit_allowances() -> None:
    report = {
        "status": "PASS",
        "trust_boundary": "bounded_code",
        "trust_boundary_note": "Bounded Kani proof.",
        "checker": {
            "name": "kani",
            "pinned_version": "0.68.0",
            "rust_toolchain_version": "1.100.0",
            "solver": "cadical",
        },
        "policy_base": "origin/main",
        "lock_mode": "bootstrap",
        "bootstrap": True,
        "repin": False,
        "changed_locked_files": [
            {"kind": "policy", "path": ".brigade/proof-policy.json", "change": "added"},
            {"kind": "spec", "path": "proofs/h.rs", "change": "added"},
        ],
        "configured_audit_allowances": [
            {
                "rule": "unsafe_in_impl",
                "paths": ["src/fsio.rs"],
                "reason": "Pre-existing POSIX wrapper.",
            }
        ],
        "targets": [
            {
                "target_id": "t1",
                "status": "PROVED",
                "fresh": True,
                "cache_mode": "incremental",
                "harness_result": "successful",
                "unwinding_assertions_enabled": True,
                "assertion_reach_checks_enabled": True,
                "observed_bounds": [],
                "observed_stubs": [],
                "observed_assumptions": [],
                "observed_axioms": [],
                "applied_audit_allowances": [
                    {
                        "rule": "unsafe_in_impl",
                        "path": "src/fsio.rs",
                        "location": "src/fsio.rs:10",
                        "reason": "Pre-existing POSIX wrapper.",
                    }
                ],
            }
        ],
        "failures": [],
    }
    md = summary.render_gate_markdown(report)
    assert "**Lock Mode:** `bootstrap`" in md
    assert "**Audit Allowances:** `unsafe_in_impl` on `src/fsio.rs` (Pre-existing POSIX wrapper.)" in md
    assert "### Changed Locked Files" in md
    assert "- `added` (`policy`): `.brigade/proof-policy.json`" in md
    assert "audit_allowances: unsafe_in_impl at src/fsio.rs:10" in md

    repin_report = dict(report, lock_mode="repin", bootstrap=False, repin=True)
    repin_md = summary.render_gate_markdown(repin_report)
    assert "**Lock Mode:** `repin`" in repin_md
    assert "human review required" in repin_md
