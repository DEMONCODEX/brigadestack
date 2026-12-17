"""Tests for scripts/verify_mutation_probe.py (Phase 3 of #3569)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_mutation_probe as probe  # noqa: E402


def _tree_digest(root: Path) -> dict[str, str]:
    """Capture relative paths and SHA-256 digests of every file under ``root``."""
    snapshot: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            snapshot[rel] = f"symlink:{path.readlink()}"
        elif path.is_file():
            snapshot[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        elif path.is_dir():
            snapshot[rel] = "dir"
    return snapshot


def _make_toy_repo(tmp_path: Path) -> tuple[Path, str]:
    """Create a small toy Python repository and a unified diff touching selected lines."""
    repo = tmp_path / "toy_repo"
    repo.mkdir()

    calc_src = "\n".join(
        [
            '"""Toy calculator module."""',
            "",
            "def unchanged_helper(x: int) -> bool:",
            "    return x == 99",
            "",
            "def is_adult(age: int) -> bool:",
            "    return age >= 18",
            "",
            "def combine_flags(a: bool, b: bool) -> bool:",
            "    if not (a and b):",
            "        return False",
            "    return True",
            "",
            "def unused_score(n: int) -> int:",
            "    return n + 0",
            "",
        ]
    )
    (repo / "calc.py").write_text(calc_src, encoding="utf-8")

    test_src = "\n".join(
        [
            "import calc",
            "",
            "def test_is_adult():",
            "    assert calc.is_adult(18) is True",
            "    assert calc.is_adult(17) is False",
            "",
            "def test_combine_flags():",
            "    assert calc.combine_flags(True, True) is True",
            "    assert calc.combine_flags(True, False) is False",
            "",
            "def test_unused_score_weak():",
            "    # Calls unused_score without asserting the return value.",
            "    calc.unused_score(5)",
            "",
        ]
    )
    (repo / "test_calc.py").write_text(test_src, encoding="utf-8")

    diff_text = "\n".join(
        [
            "diff --git a/calc.py b/calc.py",
            "--- a/calc.py",
            "+++ b/calc.py",
            "@@ -7,1 +7,1 @@",
            "-    return age > 18",
            "+    return age >= 18",
            "@@ -10,2 +10,2 @@",
            "-    if not (a or b):",
            "-        return True",
            "+    if not (a and b):",
            "+        return False",
            "@@ -15,1 +15,1 @@",
            "-    return n - 0",
            "+    return n + 0",
            "",
        ]
    )
    return repo, diff_text


class TestDiffParsing:
    def test_multi_hunk_and_crlf(self) -> None:
        diff = (
            "diff --git a/pkg/mod.py b/pkg/mod.py\r\n"
            "--- a/pkg/mod.py\r\n"
            "+++ b/pkg/mod.py\r\n"
            "@@ -2,0 +3,2 @@\r\n"
            "+x = 1\r\n"
            "+y = 2\r\n"
            "@@ -10,1 +12,1 @@\r\n"
            "-return a < b\r\n"
            "+return a <= b\r\n"
            "@@ -20,2 +22,0 @@\r\n"
            "-old1\r\n"
            "-old2\r\n"
        )
        changes = probe.parse_unified_diff(diff)
        assert len(changes) == 1
        assert changes[0].path == "pkg/mod.py"
        assert changes[0].changed_lines == (3, 4, 12)
        assert changes[0].deleted is False
        assert changes[0].binary is False

    def test_deleted_binary_and_non_python_files(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "README.md").write_text("# hi\n", encoding="utf-8")
        diff = "\n".join(
            [
                "diff --git a/deleted.py b/deleted.py",
                "deleted file mode 100644",
                "--- a/deleted.py",
                "+++ /dev/null",
                "@@ -1,2 +0,0 @@",
                "-x = 1",
                "-y = 2",
                "diff --git a/image.png b/image.png",
                "Binary files a/image.png and b/image.png differ",
                "diff --git a/README.md b/README.md",
                "--- a/README.md",
                "+++ b/README.md",
                "@@ -1,1 +1,1 @@",
                "-# old",
                "+# hi",
                "",
            ]
        )
        plan = probe.build_mutation_plan(repo, diff)
        assert plan["candidate_count"] == 0
        reasons = {(s["path"], s["reason"]) for s in plan["skipped"]}
        assert ("deleted.py", "deleted_file") in reasons
        assert ("image.png", "binary_file") in reasons
        assert ("README.md", "non_python_file") in reasons

    def test_malformed_hunk_count_raises(self) -> None:
        bad_diff = "\n".join(
            [
                "diff --git a/a.py b/a.py",
                "--- a/a.py",
                "+++ b/a.py",
                "@@ -1,1 +1,3 @@",
                "-old",
                "+only_one_new_line",
                "",
            ]
        )
        with pytest.raises(probe.DiffParseError, match="hunk line count mismatch"):
            probe.parse_unified_diff(bad_diff)


class TestCandidateGeneration:
    def test_deterministic_candidates_only_on_changed_lines(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan_a = probe.build_mutation_plan(repo, diff_text)
        plan_b = probe.build_mutation_plan(repo, diff_text)
        assert json.dumps(plan_a, sort_keys=True) == json.dumps(plan_b, sort_keys=True)

        assert plan_a["schema"] == probe.PLAN_SCHEMA
        assert plan_a["mode"] == "shadow"
        assert plan_a["gate_integrated"] is False
        assert plan_a["candidate_count"] > 0

        # Line 4 (unchanged_helper: return x == 99) must NOT have any candidates.
        lines = {c["line"] for c in plan_a["candidates"]}
        assert 4 not in lines
        assert lines.issubset({7, 10, 11, 15})

        kinds = {c["kind"] for c in plan_a["candidates"]}
        assert "boundary_shift" in kinds
        assert "boolean_op_flip" in kinds
        assert "boolean_literal_flip" in kinds
        assert "unary_not_removal" in kinds
        assert "arithmetic_flip" in kinds
        assert "numeric_boundary_shift" in kinds

        # Every candidate must apply cleanly and produce syntactically valid Python.
        src = (repo / "calc.py").read_text(encoding="utf-8")
        for cand in plan_a["candidates"]:
            assert cand["id"].startswith("mut-")
            assert cand["description"]
            mutated, err = probe._apply_candidate_to_source(src, cand)
            assert err is None
            assert mutated is not None
            compile(mutated, "calc.py", "exec")

    def test_skips_unsafe_and_unparseable_cases_with_reasons(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
        (repo / "notes.py").write_text(
            "\n".join(
                [
                    '"""Module docstring."""',
                    "# just a comment",
                    "",
                    "x: int = 1",
                    "pass",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        diff = "\n".join(
            [
                "diff --git a/broken.py b/broken.py",
                "--- a/broken.py",
                "+++ b/broken.py",
                "@@ -1,1 +1,1 @@",
                "-def ok():",
                "+def bad(:",
                "diff --git a/notes.py b/notes.py",
                "--- a/notes.py",
                "+++ b/notes.py",
                "@@ -1,5 +1,5 @@",
                '-"""Old."""',
                "-# old",
                "-",
                "-x: int = 0",
                "-pass",
                '+"""Module docstring."""',
                "+# just a comment",
                "+",
                "+x: int = 1",
                "+pass",
                "",
            ]
        )
        plan = probe.build_mutation_plan(repo, diff)
        # Line 4 has numeric constant `1`, which produces a candidate; lines 1, 2, 3, 5 are skipped.
        assert plan["candidate_count"] == 1
        assert plan["candidates"][0]["line"] == 4
        skipped_map = {(s["path"], s["line"]): s["reason"] for s in plan["skipped"]}
        assert ("broken.py", 1) in skipped_map and skipped_map[("broken.py", 1)] == "syntax_error"
        assert skipped_map[("notes.py", 1)] == "docstring"
        assert skipped_map[("notes.py", 2)] == "non_executable_line"
        assert skipped_map[("notes.py", 3)] == "non_executable_line"
        assert skipped_map[("notes.py", 5)] == "no_supported_mutation_site"

    def test_multi_space_comparison_operators_apply_cleanly(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        src = "def f(a, b):\n    return (a is   not None) and (a not   in b)\n"
        (repo / "mod.py").write_text(src, encoding="utf-8")
        diff = (
            "diff --git a/mod.py b/mod.py\n"
            "--- a/mod.py\n"
            "+++ b/mod.py\n"
            "@@ -2,1 +2,1 @@\n"
            "-    return False\n"
            "+    return (a is   not None) and (a not   in b)\n"
        )
        plan = probe.build_mutation_plan(repo, diff)
        originals = {c["original"] for c in plan["candidates"]}
        assert "is   not" in originals
        assert "not   in" in originals
        for cand in plan["candidates"]:
            mutated, err = probe._apply_candidate_to_source(src, cand)
            assert err is None
            assert mutated is not None


class TestRunnerIsolationAndBudgets:
    def test_killed_vs_survived_and_no_writes_to_source_tree(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        before = _tree_digest(repo)

        plan = probe.build_mutation_plan(repo, diff_text)
        # Fake fast test runner executing the toy test assertions directly via python -c.
        test_argv = [
            sys.executable,
            "-c",
            (
                "import test_calc; "
                "test_calc.test_is_adult(); "
                "test_calc.test_combine_flags(); "
                "test_calc.test_unused_score_weak()"
            ),
        ]
        report = probe.run_mutation_probe(
            repo,
            plan,
            test_argv,
            budget=probe.BudgetConfig(max_candidates=20, max_wall_seconds=30.0, per_candidate_timeout_seconds=5.0),
        )
        after = _tree_digest(repo)
        assert before == after

        assert report["schema"] == probe.REPORT_SCHEMA
        assert report["mode"] == "shadow"
        assert report["gate_integrated"] is False
        assert report["budget_exhausted"] is False
        assert report["counts"]["total"] == plan["candidate_count"]
        assert report["counts"]["killed"] >= 3
        assert report["counts"]["survived"] >= 2  # unused_score mutations survive
        assert report["counts"]["unscored"] == 0
        assert report["counts"]["error"] == 0
        assert report["status"] == "survived_mutants"
        assert report["mutation_score_bps"] is not None
        assert 0 < report["mutation_score_bps"] < 10000
        assert report["budget_used"]["candidates_attempted"] == plan["candidate_count"]

    def test_subprocess_env_prepends_snapshot_src_and_root_to_pythonpath(self, tmp_path: Path) -> None:
        snap = tmp_path / "snap"
        (snap / "src").mkdir(parents=True)
        env = probe._build_subprocess_env(snap)
        parts = env["PYTHONPATH"].split(os.pathsep)
        assert parts[0] == str(snap / "src")
        assert parts[1] == str(snap)
        assert env["PYTHONDONTWRITEBYTECODE"] == "1"

    def test_budget_exhaustion_max_candidates_all_unscored_never_passed(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan = probe.build_mutation_plan(repo, diff_text)
        assert plan["candidate_count"] >= 4

        test_argv = [sys.executable, "-c", "import sys; sys.exit(1)"]

        # Case 1: max_candidates=0 -> every single candidate is unscored.
        report_zero = probe.run_mutation_probe(
            repo,
            plan,
            test_argv,
            budget=probe.BudgetConfig(max_candidates=0, max_wall_seconds=30.0),
        )
        assert report_zero["budget_exhausted"] is True
        assert report_zero["status"] == "unscored_budget_exhausted"
        assert report_zero["status"] != "passed"
        assert report_zero["counts"]["unscored"] == plan["candidate_count"]
        assert report_zero["counts"]["killed"] == 0
        assert report_zero["counts"]["survived"] == 0
        assert report_zero["mutation_score_bps"] is None
        assert report_zero["budget_used"]["candidates_attempted"] == 0
        assert all(r["outcome"] == "unscored" for r in report_zero["results"])

        # Case 2: max_candidates=2 -> 2 killed, rest unscored.
        report_two = probe.run_mutation_probe(
            repo,
            plan,
            test_argv,
            budget=probe.BudgetConfig(max_candidates=2, max_wall_seconds=30.0),
            verify_baseline=False,
        )
        assert report_two["budget_exhausted"] is True
        assert report_two["status"] == "unscored_budget_exhausted"
        assert report_two["counts"]["killed"] == 2
        assert report_two["counts"]["unscored"] == plan["candidate_count"] - 2
        assert report_two["budget_used"]["candidates_attempted"] == 2

    def test_already_failing_baseline_never_inflates_kills(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan = probe.build_mutation_plan(repo, diff_text)
        report = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-c", "import sys; sys.exit(1)"],
            budget=probe.BudgetConfig(max_candidates=5, max_wall_seconds=30.0),
        )
        assert report["baseline"]["checked"] is True
        assert report["baseline"]["passed"] is False
        assert report["baseline"]["exit_code"] == 1
        assert report["counts"]["killed"] == 0
        assert report["counts"]["survived"] == 0
        assert report["counts"]["error"] == plan["candidate_count"]
        assert report["mutation_score_bps"] is None
        assert report["budget_used"]["candidates_attempted"] == 0
        assert all(r["reason"] == "baseline_tests_failed_exit_1" for r in report["results"])

    def test_budget_exhaustion_wall_clock_and_runner_time(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan = probe.build_mutation_plan(repo, diff_text)
        assert plan["candidate_count"] >= 3

        # Deterministic fake clock advancing 1.0s per call to simulate wall-clock exhaustion.
        ticks = iter([0.0, 0.0, 0.1, 0.5, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0])

        def fake_clock() -> float:
            return next(ticks, 100.0)

        report_wall = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-c", "import sys; sys.exit(1)"],
            budget=probe.BudgetConfig(max_candidates=20, max_wall_seconds=1.0, per_candidate_timeout_seconds=5.0),
            verify_baseline=False,
            clock=fake_clock,
        )
        assert report_wall["budget_exhausted"] is True
        assert report_wall["status"] == "unscored_budget_exhausted"
        assert report_wall["counts"]["unscored"] >= 1
        assert any(r["reason"] == "budget_exhausted_wall_clock" for r in report_wall["results"])

        # Runner-time budget exhaustion: max_runner_seconds=0.0 exhausts immediately.
        report_runner = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-c", "import sys; sys.exit(1)"],
            budget=probe.BudgetConfig(
                max_candidates=20,
                max_wall_seconds=30.0,
                max_runner_seconds=0.0,
                per_candidate_timeout_seconds=5.0,
            ),
        )
        assert report_runner["budget_exhausted"] is True
        assert report_runner["counts"]["unscored"] == plan["candidate_count"]
        assert all(r["reason"] == "budget_exhausted_runner_time" for r in report_runner["results"])

    def test_zero_budget_skips_snapshot_copy(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan = probe.build_mutation_plan(repo, diff_text)

        def fail_copy(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("_copy_repo_snapshot should not be called when budget is already exhausted")

        monkeypatch.setattr(probe, "_copy_repo_snapshot", fail_copy)
        report = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-c", "pass"],
            budget=probe.BudgetConfig(max_candidates=5, max_wall_seconds=0.0),
        )
        assert report["budget_exhausted"] is True
        assert report["counts"]["unscored"] == plan["candidate_count"]

    def test_timeout_cleanup_and_source_tree_untouched(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan = probe.build_mutation_plan(repo, diff_text)
        # Keep just 2 candidates so the timeout test runs quickly.
        plan["candidates"] = plan["candidates"][:2]
        plan["candidate_count"] = 2

        before_repo = _tree_digest(repo)
        tmp_root = Path(tempfile.gettempdir())
        before_temps = set(tmp_root.glob("brigade-mutation-probe-*"))

        report = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-c", "import time; time.sleep(5)"],
            budget=probe.BudgetConfig(
                max_candidates=2,
                max_wall_seconds=30.0,
                per_candidate_timeout_seconds=0.15,
            ),
            verify_baseline=False,
        )

        after_repo = _tree_digest(repo)
        after_temps = set(tmp_root.glob("brigade-mutation-probe-*"))
        assert before_repo == after_repo
        assert after_temps - before_temps == set()

        assert report["counts"]["error"] == 2
        assert report["counts"]["unscored"] == 0
        assert report["status"] == "error"
        assert all(r["outcome"] == "error" and r["reason"] == "candidate_timeout" for r in report["results"])

    @pytest.mark.skipif(os.name != "posix", reason="POSIX process-group test")
    def test_timeout_kills_orphaned_child_holding_pipe(self, tmp_path: Path) -> None:
        pid_file = tmp_path / "child.pid"
        # Parent spawns a sleeping child inheriting stdout/stderr, writes child's pid, and exits immediately.
        script = (
            "import pathlib, subprocess, sys; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8')"
        )
        exit_code, _dur, timed_out, spawn_err = probe._run_test_subprocess(
            [sys.executable, "-c", script],
            tmp_path,
            0.2,
            probe.time.monotonic,
        )
        assert spawn_err is None
        assert timed_out is True
        assert exit_code is None
        child_pid = int(pid_file.read_text(encoding="utf-8"))
        deadline = probe.time.monotonic() + 2.0
        alive = True
        while probe.time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            probe.time.sleep(0.02)
        assert alive is False

    def test_malformed_and_unrunnable_candidates_are_error_not_unscored(self, tmp_path: Path) -> None:
        repo, _ = _make_toy_repo(tmp_path)
        manifest = {
            "schema": probe.PLAN_SCHEMA,
            "candidates": [
                {
                    "id": "mut-bad-original",
                    "path": "calc.py",
                    "line": 7,
                    "col": 15,
                    "end_line": 7,
                    "end_col": 17,
                    "kind": "boundary_shift",
                    "original": "NOPE",
                    "replacement": "<",
                    "description": "mismatched original",
                },
                {
                    "id": "mut-bad-syntax",
                    "path": "calc.py",
                    "line": 7,
                    "col": 15,
                    "end_line": 7,
                    "end_col": 17,
                    "kind": "boundary_shift",
                    "original": ">=",
                    "replacement": "===invalid===",
                    "description": "invalid syntax replacement",
                },
                {
                    "id": "mut-missing-field",
                    "path": "calc.py",
                    "line": 7,
                },
            ],
            "skipped": [],
        }
        report = probe.run_mutation_probe(
            repo,
            manifest,
            [sys.executable, "-c", "import sys; sys.exit(0)"],
            budget=probe.BudgetConfig(max_candidates=10, max_wall_seconds=30.0),
        )
        assert report["counts"]["error"] == 3
        assert report["counts"]["unscored"] == 0
        assert report["status"] == "error"
        assert all(r["outcome"] == "error" for r in report["results"])

        # Unspawnable test command also yields error, not unscored.
        valid_plan = probe.build_mutation_plan(
            repo,
            "\n".join(
                [
                    "diff --git a/calc.py b/calc.py",
                    "--- a/calc.py",
                    "+++ b/calc.py",
                    "@@ -7,1 +7,1 @@",
                    "-    return age > 18",
                    "+    return age >= 18",
                    "",
                ]
            ),
        )
        spawn_report = probe.run_mutation_probe(
            repo,
            valid_plan,
            ["/nonexistent/brigade-missing-test-runner-binary"],
            budget=probe.BudgetConfig(max_candidates=5, max_wall_seconds=30.0),
        )
        assert spawn_report["counts"]["error"] == valid_plan["candidate_count"]
        assert spawn_report["counts"]["unscored"] == 0
        assert all(r["reason"].startswith("runner_spawn_error:") for r in spawn_report["results"])

    def test_stale_manifest_rejected_when_source_file_changes(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        plan = probe.build_mutation_plan(repo, diff_text)
        assert "calc.py" in plan["file_digests"]

        # Edit calc.py after planning so the file digest no longer matches.
        calc_path = repo / "calc.py"
        calc_path.write_text(calc_path.read_text(encoding="utf-8") + "\n# edited after plan\n", encoding="utf-8")

        report = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-c", "import sys; sys.exit(0)"],
            budget=probe.BudgetConfig(max_candidates=10, max_wall_seconds=30.0),
        )
        assert report["counts"]["error"] == plan["candidate_count"]
        assert report["counts"]["killed"] == 0
        assert report["counts"]["survived"] == 0
        assert all(r["reason"] == "stale_manifest: source file changed since plan" for r in report["results"])


class TestPathContainmentAndSymlinks:
    @pytest.mark.parametrize(
        "bad_path",
        [
            "../outside.py",
            "a/../../outside.py",
            "/etc/passwd",
            "pkg\\mod.py",
            "C:mod.py",
            "./mod.py",
        ],
    )
    def test_diff_path_traversal_refused(self, tmp_path: Path, bad_path: str) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        diff = "\n".join(
            [
                f"diff --git a/{bad_path} b/{bad_path}",
                f"--- a/{bad_path}",
                f"+++ b/{bad_path}",
                "@@ -1,1 +1,1 @@",
                "-x = 1",
                "+x = 2",
                "",
            ]
        )
        with pytest.raises(probe.PathContainmentError):
            probe.build_mutation_plan(repo, diff)

    def test_symlink_file_and_dir_escape_refused(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        secret = outside / "secret.py"
        secret.write_text("x = 1\n", encoding="utf-8")

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "link_file.py").symlink_to(secret)
        (repo / "link_dir").symlink_to(outside, target_is_directory=True)

        diff_file = "\n".join(
            [
                "diff --git a/link_file.py b/link_file.py",
                "--- a/link_file.py",
                "+++ b/link_file.py",
                "@@ -1,1 +1,1 @@",
                "-x = 0",
                "+x = 1",
                "",
            ]
        )
        with pytest.raises(probe.PathContainmentError, match="symlink"):
            probe.build_mutation_plan(repo, diff_file)

        diff_dir = "\n".join(
            [
                "diff --git a/link_dir/secret.py b/link_dir/secret.py",
                "--- a/link_dir/secret.py",
                "+++ b/link_dir/secret.py",
                "@@ -1,1 +1,1 @@",
                "-x = 0",
                "+x = 1",
                "",
            ]
        )
        with pytest.raises(probe.PathContainmentError, match="symlink"):
            probe.build_mutation_plan(repo, diff_dir)

        # Also refused if injected directly into a manifest passed to run_mutation_probe.
        bad_manifest = {
            "schema": probe.PLAN_SCHEMA,
            "candidates": [
                {
                    "id": "mut-escape",
                    "path": "link_file.py",
                    "line": 1,
                    "col": 4,
                    "end_line": 1,
                    "end_col": 5,
                    "kind": "numeric_boundary_shift",
                    "original": "1",
                    "replacement": "0",
                    "description": "escape attempt",
                }
            ],
            "skipped": [],
        }
        with pytest.raises(probe.PathContainmentError, match="symlink"):
            probe.run_mutation_probe(repo, bad_manifest, [sys.executable, "-c", "pass"])
        assert secret.read_text(encoding="utf-8") == "x = 1\n"


class TestCliEndToEnd:
    def test_cli_plan_and_run_with_manifest(self, tmp_path: Path) -> None:
        repo, diff_text = _make_toy_repo(tmp_path)
        diff_file = tmp_path / "change.diff"
        diff_file.write_text(diff_text, encoding="utf-8")
        manifest_file = tmp_path / "manifest.json"
        report_file = tmp_path / "report.json"

        before = _tree_digest(repo)

        plan_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "verify_mutation_probe.py"),
                "plan",
                "--repo-root",
                str(repo),
                "--diff-file",
                str(diff_file),
                "--output",
                str(manifest_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert plan_proc.returncode == 0, plan_proc.stderr
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        assert manifest["candidate_count"] > 0

        test_argv = [
            sys.executable,
            "-c",
            "import test_calc; test_calc.test_is_adult(); test_calc.test_combine_flags()",
        ]
        run_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "verify_mutation_probe.py"),
                "run",
                "--repo-root",
                str(repo),
                "--manifest",
                str(manifest_file),
                "--test-argv-json",
                json.dumps(test_argv),
                "--max-candidates",
                "3",
                "--output",
                str(report_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run_proc.returncode == 0, run_proc.stderr
        report = json.loads(report_file.read_text(encoding="utf-8"))
        assert report["schema"] == probe.REPORT_SCHEMA
        assert report["budget_exhausted"] is True
        assert report["budget_used"]["candidates_attempted"] == 3
        assert report["counts"]["unscored"] == manifest["candidate_count"] - 3
        assert _tree_digest(repo) == before

    def test_cli_run_with_nodeid_on_toy_repo(self, tmp_path: Path) -> None:
        repo, _ = _make_toy_repo(tmp_path)
        diff_one_line = "\n".join(
            [
                "diff --git a/calc.py b/calc.py",
                "--- a/calc.py",
                "+++ b/calc.py",
                "@@ -7,1 +7,1 @@",
                "-    return age > 18",
                "+    return age >= 18",
                "",
            ]
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "verify_mutation_probe.py"),
                "run",
                "--repo-root",
                str(repo),
                "--diff-stdin",
                "--nodeid",
                "test_calc.py::test_is_adult",
                "--max-candidates",
                "5",
            ],
            input=diff_one_line,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        report = json.loads(proc.stdout)
        assert report["status"] == "all_killed"
        assert report["counts"]["killed"] == report["counts"]["total"]
        assert report["counts"]["survived"] == 0
        assert report["mutation_score_bps"] == 10000

    def test_cli_pytest_usage_error_via_test_argv_json_is_error_not_killed(self, tmp_path: Path) -> None:
        repo, _ = _make_toy_repo(tmp_path)
        diff_one_line = (
            "diff --git a/calc.py b/calc.py\n"
            "--- a/calc.py\n"
            "+++ b/calc.py\n"
            "@@ -7,1 +7,1 @@\n"
            "-    return age > 18\n"
            "+    return age >= 18\n"
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "verify_mutation_probe.py"),
                "run",
                "--repo-root",
                str(repo),
                "--diff-stdin",
                "--test-argv-json",
                json.dumps([sys.executable, "-m", "pytest", "-q", "tests/does_not_exist.py"]),
                "--max-candidates",
                "2",
            ],
            input=diff_one_line,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        report = json.loads(proc.stdout)
        assert report["counts"]["killed"] == 0
        assert report["counts"]["error"] == report["counts"]["total"]
        assert all(r["reason"].startswith("pytest_runner_error_exit_") for r in report["results"])

    def test_pytest_collection_error_after_passing_baseline_counts_as_killed(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "mod.py").write_text("VALUE = 10 / 1\n", encoding="utf-8")
        (repo / "test_mod.py").write_text(
            "import mod\n\ndef test_val():\n    assert mod.VALUE == 10\n", encoding="utf-8"
        )
        diff = (
            "diff --git a/mod.py b/mod.py\n"
            "--- a/mod.py\n"
            "+++ b/mod.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-VALUE = 10 / 2\n"
            "+VALUE = 10 / 1\n"
        )
        plan = probe.build_mutation_plan(repo, diff)
        # Keep the `1 -> 0` numeric_boundary_shift mutant, which triggers ZeroDivisionError on import (pytest exit 2).
        zero_div = [c for c in plan["candidates"] if c["original"] == "1" and c["replacement"] == "0"]
        assert len(zero_div) == 1
        plan["candidates"] = zero_div
        plan["candidate_count"] = 1

        report = probe.run_mutation_probe(
            repo,
            plan,
            [sys.executable, "-m", "pytest", "-q", "test_mod.py::test_val"],
            budget=probe.BudgetConfig(max_candidates=2, max_wall_seconds=30.0),
            pytest_mode=True,
        )
        assert report["baseline"]["passed"] is True
        assert report["counts"]["killed"] == 1
        assert report["counts"]["error"] == 0
        assert report["results"][0]["exit_code"] in (2, 4)
        # Empty collection (exit 5) and internal error (exit 3) stay runner errors even after a passing baseline.
        assert probe._classify_exit_code(5, True, baseline_passed=True) == ("error", "pytest_runner_error_exit_5")
        assert probe._classify_exit_code(3, True, baseline_passed=True) == ("error", "pytest_runner_error_exit_3")

    def test_cli_returns_exit_2_on_path_escape(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        bad_diff = "diff --git a/../x.py b/../x.py\n--- a/../x.py\n+++ b/../x.py\n@@ -1,1 +1,1 @@\n-a=1\n+a=2\n"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "verify_mutation_probe.py"),
                "plan",
                "--repo-root",
                str(repo),
                "--diff-stdin",
            ],
            input=bad_diff,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2
        assert "error:" in proc.stderr
