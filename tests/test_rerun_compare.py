"""Tests for the private claim-versus-observation comparison in work_cmd.rerun_compare.

Inputs are built in memory to match what verification.py writes. The only
writer code used is the pure parsers for test outcomes and inherited environment.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from brigade.work_cmd import rerun_compare as rc
from brigade.work_cmd import verify_argv_files, verify_gate, verify_receipt_details

TREE = "a" * 40
OTHER_TREE = "b" * 40
# The writer stamps the plan snapshot with the receipt tree.
SNAPSHOT = TREE
ARGV = ["python3", "-m", "pytest", "tests/test_a.py", "tests/test_b.py"]
PASSED = {
    "passed": 12,
    "failed": 0,
    "errors": 0,
    "skipped": 1,
    "xfailed": 0,
    "xpassed": 0,
    "deselected": 0,
    "no_tests_ran": False,
}
NO_TESTS = {**dict.fromkeys(rc._COUNT_KEYS, 0), "no_tests_ran": True}


def _hashes(target: str, **changed: str) -> dict[str, str]:
    """Hashes keyed by absolute path under a target, as argv_file_hashes writes them."""
    digests = {"tests/test_a.py": "1" * 64, "tests/test_b.py": "2" * 64, **changed}
    return {f"{target}/{name}": digest for name, digest in digests.items()}


def _command(base_argv: list[str] | None = None, /, **over: Any) -> dict[str, Any]:
    command: dict[str, Any] = {
        "command": " ".join(base_argv or ARGV),
        "env": [],
        "status": "completed",
        "exit_code": 0,
        "argv": list(base_argv or ARGV),
        "test_outcomes": dict(PASSED),
    }
    command.update(over)
    return command


def _receipt(run_id: str = "run-claim", commands: list[dict[str, Any]] | None = None, **over: Any) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "schema_version": 2,
        "run_id": run_id,
        "status": "completed",
        "commands": commands if commands is not None else [_command()],
        "target": "/work/claim",
        "planned_commands": [" ".join(ARGV)],
        "argv_file_hashes": _hashes("/work/claim"),
        "tree_fingerprint": TREE,
        "tree_stable": True,
        # Plan coverage is stamped below, so the writer keeps py_set and omits it only when PY was unset.
        "inherited_test_env": verify_receipt_details.inherited_test_env({}, include_py=True),
        "gating": {
            "mode": "required_check",
            "plan": {
                "schema_version": 1,
                "mode": "selective",
                "snapshot_tree": SNAPSHOT,
                "required_files": ["tests/test_b.py", "tests/test_a.py"],
                "missing_files": [],
                "run_argv": ARGV,
            },
        },
    }
    receipt.update(over)
    return receipt


def _observed(**over: Any) -> dict[str, Any]:
    over.setdefault("target", "/work/observed")
    over.setdefault("argv_file_hashes", _hashes(over["target"]))
    over.setdefault("run_id", "run-observed")
    return _receipt(**over)


def _compare(claim: Any = None, observed: Any = None, *, ci: Any = 0, oi: Any = 0, source: Any = None):
    sources = source if isinstance(source, (list, tuple)) else [] if source is None else [source]
    claim = _receipt() if claim is None else claim
    observed = _observed() if observed is None else observed
    return rc._compare_invocation(claim, ci, observed, oi, claim_sources=sources)


def _codes(result: rc._Comparison) -> set[rc._Code]:
    return {blocker.code for blocker in result.blockers}


def _mutated(base: dict[str, Any], mutate) -> dict[str, Any]:
    copied = copy.deepcopy(base)
    mutate(copied)
    return copied


def test_agreeing_pair_is_a_positive_match() -> None:
    result = _compare()
    assert result.comparable and result.matches
    assert result.blockers == () and result.differences == ()


def test_planned_files_compare_regardless_of_order() -> None:
    observed = _mutated(
        _observed(), lambda r: r["gating"]["plan"].update(required_files=["tests/test_a.py", "tests/test_b.py"])
    )
    assert _compare(observed=observed).matches


def test_receipts_without_a_plan_stamp_cannot_show_py_was_unset() -> None:
    claim = _receipt()
    del claim["gating"]
    observed = _observed()
    del observed["gating"]
    result = _compare(claim, observed)
    assert result.blockers == (rc._Blocker(rc._Code.ENV_UNKNOWN),)
    assert not result.matches


@pytest.mark.parametrize(
    "observed_argv",
    [
        ["python3", "-m", "pytest", "tests/test_b.py", "tests/test_a.py"],
        ["python3", "-m", "pytest", "tests/test_a.py"],
        [*ARGV, "-k", "slow"],
        ["python", "-m", "pytest", "tests/test_a.py", "tests/test_b.py"],
    ],
)
def test_equal_counts_with_other_argv_do_not_match(observed_argv: list[str]) -> None:
    observed = _observed(commands=[_command(observed_argv)])
    result = _compare(observed=observed)
    assert _codes(result) == {rc._Code.ARGV_MISMATCH}
    assert not result.matches and not result.comparable


def test_equal_counts_with_other_planned_files_do_not_match() -> None:
    observed = _mutated(
        _observed(), lambda r: r["gating"]["plan"].update(required_files=["tests/test_a.py", "tests/other.py"])
    )
    assert _codes(_compare(observed=observed)) == {rc._Code.PLAN_FILES_MISMATCH}


def test_claimed_plan_needs_observed_plan() -> None:
    observed = _observed()
    del observed["gating"]
    # Without the plan stamp the omitted py_set is ambiguous too.
    assert _codes(_compare(observed=observed)) == {
        rc._Code.SNAPSHOT_UNKNOWN,
        rc._Code.PLAN_FILES_UNKNOWN,
        rc._Code.ENV_UNKNOWN,
    }


def test_plan_error_and_malformed_plan_block() -> None:
    errored = _mutated(_receipt(), lambda r: r["gating"]["plan"].update(mode="error"))
    assert rc._Blocker(rc._Code.PLAN_UNUSABLE, rc._Party.CLAIM) in _compare(errored).blockers
    malformed = _mutated(_receipt(), lambda r: r["gating"]["plan"].update(required_files="tests/test_a.py"))
    assert rc._Blocker(rc._Code.MALFORMED, rc._Party.CLAIM) in _compare(malformed).blockers


def test_wrong_tree_blocks() -> None:
    result = _compare(observed=_observed(tree_fingerprint=OTHER_TREE))
    assert _codes(result) == {rc._Code.TREE_MISMATCH}


def test_wrong_snapshot_tree_blocks() -> None:
    observed = _mutated(_observed(), lambda r: r["gating"]["plan"].update(snapshot_tree=OTHER_TREE))
    assert _codes(_compare(observed=observed)) == {rc._Code.SNAPSHOT_MISMATCH}


def test_observed_plan_without_snapshot_is_unknown_when_claim_has_one() -> None:
    observed = _mutated(_observed(), lambda r: r["gating"]["plan"].update(snapshot_tree=None))
    assert _codes(_compare(observed=observed)) == {rc._Code.SNAPSHOT_UNKNOWN}


def test_claim_without_snapshot_does_not_require_one() -> None:
    claim = _mutated(_receipt(), lambda r: r["gating"]["plan"].update(snapshot_tree=None))
    assert _compare(claim).matches


@pytest.mark.parametrize("field", ["tree_fingerprint"])
def test_missing_or_malformed_tree_blocks(field: str) -> None:
    missing = _receipt()
    missing[field] = None
    assert rc._Blocker(rc._Code.TREE_UNKNOWN, rc._Party.CLAIM) in _compare(missing).blockers
    assert (
        rc._Blocker(rc._Code.TREE_UNKNOWN, rc._Party.OBSERVED) in _compare(observed=_observed(**{field: None})).blockers
    )
    assert (
        rc._Blocker(rc._Code.MALFORMED, rc._Party.OBSERVED) in _compare(observed=_observed(**{field: "HEAD"})).blockers
    )
    assert not _compare(_receipt(**{field: "A" * 40})).comparable


def test_unstable_tree_blocks_either_side() -> None:
    assert rc._Blocker(rc._Code.UNSTABLE_TREE, rc._Party.CLAIM) in _compare(_receipt(tree_stable=False)).blockers
    assert (
        rc._Blocker(rc._Code.UNSTABLE_TREE, rc._Party.OBSERVED)
        in _compare(observed=_observed(tree_stable=False)).blockers
    )
    # Stability that was never observed is not evidence of stability. A fresh receipt must say True.
    for stable in (None, "yes", 1):
        claim = _compare(_receipt(tree_stable=stable))
        assert claim.blockers == (rc._Blocker(rc._Code.STABILITY_UNKNOWN, rc._Party.CLAIM),)
        assert not claim.matches
        observed = _compare(observed=_observed(tree_stable=stable))
        assert observed.blockers == (rc._Blocker(rc._Code.STABILITY_UNKNOWN, rc._Party.OBSERVED),)


def test_unknown_environment_blocks() -> None:
    claim = _receipt()
    del claim["inherited_test_env"]
    assert _compare(claim).blockers == (rc._Blocker(rc._Code.ENV_UNKNOWN, rc._Party.CLAIM),)
    observed = _observed()
    del observed["inherited_test_env"]
    assert _compare(observed=observed).blockers == (rc._Blocker(rc._Code.ENV_UNKNOWN, rc._Party.OBSERVED),)
    no_inline = _receipt()
    del no_inline["commands"][0]["env"]
    assert _compare(no_inline).blockers == (rc._Blocker(rc._Code.ENV_UNKNOWN, rc._Party.CLAIM),)


@pytest.mark.parametrize(
    "claim_env, observed_env",
    [
        ({"pythonpath_set": False}, {"pythonpath_set": True}),
        ({"pythonpath_set": False}, {"pythonpath_set": False, "py_set": True}),
        ({"pythonpath_set": False}, {"pythonpath_set": False, "PYTEST_ADDOPTS": "-x"}),
        ({"pythonpath_set": False, "PYTEST_ADDOPTS": "-x"}, {"pythonpath_set": False, "PYTEST_ADDOPTS": "-q"}),
        ({"pythonpath_set": False, "PYTEST_PLUGINS": "a"}, {"pythonpath_set": False}),
    ],
)
def test_incompatible_environment_blocks(claim_env: dict[str, Any], observed_env: dict[str, Any]) -> None:
    result = _compare(_receipt(inherited_test_env=claim_env), _observed(inherited_test_env=observed_env))
    assert _codes(result) == {rc._Code.ENV_INCOMPATIBLE}


def test_omitted_py_set_is_clear_only_beside_the_plan_stamp() -> None:
    # Known clear: the writer's own env helper with PY unset, on receipts carrying the schema 1 plan stamp.
    assert _compare().matches
    for hollow in ({}, {"plan": None}, {"plan": {"mode": "not_checked"}}, {"plan": {"schema_version": 2}}):
        gating = {"mode": "required_check", **hollow}
        result = _compare(_receipt(gating=gating), _observed(gating=copy.deepcopy(gating)))
        assert not result.matches and rc._Code.ENV_UNKNOWN in _codes(result), hollow


def test_presence_only_pythonpath_set_on_both_sides_is_unknown() -> None:
    env = verify_receipt_details.inherited_test_env({"PYTHONPATH": "/x"}, include_py=True)
    assert env == {"pythonpath_set": True}
    result = _compare(_receipt(inherited_test_env=env), _observed(inherited_test_env=copy.deepcopy(env)))
    assert result.blockers == (rc._Blocker(rc._Code.ENV_UNKNOWN),)
    one_sided = _compare(_receipt(inherited_test_env=env))
    assert one_sided.blockers == (rc._Blocker(rc._Code.ENV_INCOMPATIBLE),)


def test_presence_only_py_set_on_both_sides_is_unknown() -> None:
    env = verify_receipt_details.inherited_test_env({"PY": ".venv/bin"}, include_py=True)
    assert env == {"pythonpath_set": False, "py_set": True}
    both = _compare(_receipt(inherited_test_env=env), _observed(inherited_test_env=copy.deepcopy(env)))
    assert both.blockers == (rc._Blocker(rc._Code.ENV_UNKNOWN),)
    assert _compare(_receipt(inherited_test_env=env)).blockers == (rc._Blocker(rc._Code.ENV_INCOMPATIBLE),)
    assert _compare(observed=_observed(inherited_test_env=env)).blockers == (rc._Blocker(rc._Code.ENV_INCOMPATIBLE),)


def test_a_difference_outranks_unknown_in_the_environment() -> None:
    both_py = verify_receipt_details.inherited_test_env({"PY": "a"}, include_py=True)
    claim = _receipt(inherited_test_env={**both_py, "PYTEST_ADDOPTS": "-x"})
    observed = _observed(inherited_test_env={**both_py, "PYTEST_ADDOPTS": "-q"})
    assert _compare(claim, observed).blockers == (rc._Blocker(rc._Code.ENV_INCOMPATIBLE),)


def test_explicit_false_py_set_is_not_writer_output() -> None:
    env = {"pythonpath_set": False, "py_set": False}
    assert rc._Blocker(rc._Code.MALFORMED, rc._Party.CLAIM) in _compare(_receipt(inherited_test_env=env)).blockers


def test_equal_values_cut_at_the_writer_limit_are_unknown() -> None:
    cut = "x" * rc._ENV_VALUE_LIMIT
    env = {"pythonpath_set": False, "PYTEST_ADDOPTS": cut}
    assert _codes(_compare(_receipt(inherited_test_env=env), _observed(inherited_test_env=env))) == {
        rc._Code.ENV_UNKNOWN
    }
    just_under = {"pythonpath_set": False, "PYTEST_ADDOPTS": cut[:-1]}
    assert _compare(_receipt(inherited_test_env=just_under), _observed(inherited_test_env=just_under)).matches


def test_inline_environment_names_must_agree() -> None:
    claim = _receipt(commands=[_command(env=["A", "B"])])
    assert _compare(claim, _observed(commands=[_command(env=["B", "A"])])).matches
    assert _codes(_compare(claim, _observed(commands=[_command(env=["A"])]))) == {rc._Code.ENV_INCOMPATIBLE}


@pytest.mark.parametrize(
    "observed_command, differences",
    [
        (
            _command(status="failed", exit_code=1, test_outcomes={**PASSED, "passed": 11, "failed": 1}),
            [rc._Difference.STATUS, rc._Difference.EXIT_CODE, rc._Difference.TEST_OUTCOMES],
        ),
        (_command(test_outcomes={**PASSED, "passed": 13}), [rc._Difference.TEST_OUTCOMES]),
        (_command(test_outcomes={**PASSED, "skipped": 0, "deselected": 1}), [rc._Difference.TEST_OUTCOMES]),
        (_command(status="timed_out", exit_code=None), [rc._Difference.STATUS, rc._Difference.EXIT_CODE]),
    ],
)
def test_differing_results_are_comparable_but_not_a_match(
    observed_command: dict[str, Any], differences: list[rc._Difference]
) -> None:
    result = _compare(observed=_observed(commands=[observed_command]))
    assert result.comparable and not result.matches
    assert list(result.differences) == differences


def test_a_claimed_failure_can_match_an_observed_failure() -> None:
    failing = _command(status="failed", exit_code=1, test_outcomes={**PASSED, "passed": 11, "failed": 1})
    assert _compare(_receipt(commands=[failing]), _observed(commands=[copy.deepcopy(failing)])).matches


def test_blocked_pairs_report_no_differences() -> None:
    observed = _observed(tree_fingerprint=OTHER_TREE, commands=[_command(status="failed", exit_code=1)])
    result = _compare(observed=observed)
    assert not result.comparable and result.differences == ()


def test_absent_claim_or_observation() -> None:
    assert _compare(_receipt(commands=[])).blockers == (rc._Blocker(rc._Code.ABSENT, rc._Party.CLAIM),)
    assert _compare(ci=1).blockers == (rc._Blocker(rc._Code.ABSENT, rc._Party.CLAIM),)
    assert _compare(ci=-1).blockers == (rc._Blocker(rc._Code.ABSENT, rc._Party.CLAIM),)
    assert _compare(ci=True).blockers == (rc._Blocker(rc._Code.ABSENT, rc._Party.CLAIM),)
    assert _compare(oi=3).blockers == (rc._Blocker(rc._Code.ABSENT, rc._Party.OBSERVED),)
    assert rc._compare_invocation(None, 0, _observed(), 0).blockers == (rc._Blocker(rc._Code.ABSENT, rc._Party.CLAIM),)
    assert rc._compare_invocation(_receipt(), 0, None, 0).blockers == (
        rc._Blocker(rc._Code.ABSENT, rc._Party.OBSERVED),
    )


def test_duplicate_argv_in_either_receipt_is_ambiguous() -> None:
    twice = [_command(), _command()]
    assert _codes(_compare(_receipt(commands=twice))) == {rc._Code.AMBIGUOUS_PAIR}
    assert _codes(_compare(observed=_observed(commands=twice))) == {rc._Code.AMBIGUOUS_PAIR}
    other = _receipt(commands=[_command(["python3", "-m", "pytest", "tests/test_c.py"]), _command()])
    assert _compare(other, ci=1).matches


def test_other_command_in_the_receipt_is_ignored() -> None:
    claim = _receipt(commands=[_command(["ruff", "check", "."], test_outcomes=None), _command()])
    assert _compare(claim, ci=1).matches


@pytest.mark.parametrize("status", ["rejected", "busy", "interrupted"])
def test_commands_that_never_ran_block(status: str) -> None:
    command = {"command": "x", "env": [], "status": status, "exit_code": 2, "test_outcomes": None}
    assert rc._Blocker(rc._Code.NOT_EXECUTED, rc._Party.CLAIM) in _compare(_receipt(commands=[command])).blockers
    assert (
        rc._Blocker(rc._Code.NOT_EXECUTED, rc._Party.OBSERVED)
        in _compare(observed=_observed(commands=[command])).blockers
    )


@pytest.mark.parametrize(
    "mutation",
    [
        {"status": "weird"},
        {"status": "completed", "exit_code": 1},
        {"status": "completed", "exit_code": None},
        {"status": "completed", "exit_code": True},
        {"status": "failed", "exit_code": 0},
        {"status": "timed_out", "exit_code": 1},
        {"argv": []},
        {"argv": "pytest"},
        {"argv": ["pytest", 1]},
        {"env": "A"},
        {"test_outcomes": "12 passed"},
        {"test_outcomes": {**PASSED, "passed": -1}},
        {"test_outcomes": {**PASSED, "passed": True}},
        {"test_outcomes": {**PASSED, "no_tests_ran": True}},
        {"test_outcomes": {**NO_TESTS, "passed": 1}},
        {"test_outcomes": {k: v for k, v in PASSED.items() if k != "xfailed"}},
    ],
)
def test_malformed_command_evidence_never_matches(mutation: dict[str, Any]) -> None:
    result = _compare(_receipt(commands=[_command(**mutation)]), _observed(commands=[_command(**mutation)]))
    assert not result.comparable and not result.matches
    assert result.blockers


def test_missing_test_outcomes_never_matches() -> None:
    command = _command(test_outcomes=None)
    result = _compare(_receipt(commands=[command]), _observed(commands=[copy.deepcopy(command)]))
    assert _codes(result) == {rc._Code.OUTCOMES_MISSING}
    only_observed = _compare(observed=_observed(commands=[command]))
    assert only_observed.blockers == (rc._Blocker(rc._Code.OUTCOMES_MISSING, rc._Party.OBSERVED),)


def test_two_runs_that_ran_nothing_do_not_match() -> None:
    command = _command(test_outcomes=dict(NO_TESTS))
    result = _compare(_receipt(commands=[command]), _observed(commands=[copy.deepcopy(command)]))
    assert _codes(result) == {rc._Code.NO_MEANINGFUL_OUTCOMES}


def test_one_side_running_nothing_is_a_difference_not_a_blocker() -> None:
    result = _compare(observed=_observed(commands=[_command(test_outcomes=dict(NO_TESTS))]))
    assert result.comparable and result.differences == (rc._Difference.TEST_OUTCOMES,)


def test_bookkeeping_error_blocks() -> None:
    assert rc._Blocker(rc._Code.MALFORMED, rc._Party.CLAIM) in _compare(_receipt(bookkeeping_error=True)).blockers


# Reuse.


def _reused(source: dict[str, Any], run_id: str = "run-reuse", **over: Any) -> dict[str, Any]:
    """A reuse envelope built the way verification.py builds one, then stamped by the real helper."""
    receipt: dict[str, Any] = {
        "run_id": run_id,
        "target": source["target"],
        "status": "completed",
        "commands": copy.deepcopy(source["commands"]),
        "planned_commands": copy.deepcopy(source["planned_commands"]),
        "argv_file_hashes": copy.deepcopy(source.get("argv_file_hashes", {})),
        "inherited_test_env": copy.deepcopy(source.get("inherited_test_env")),
        "tree_fingerprint": source["tree_fingerprint"],
        "reused_from": source["run_id"],
        "gating": copy.deepcopy(source["gating"]),
    }
    verify_receipt_details.stamp_reused_tree(receipt, {"tree_fingerprint": source["tree_fingerprint"]})
    receipt.update(over)
    return receipt


def test_reused_claim_without_a_source_is_unresolved() -> None:
    source = _receipt()
    reused = _reused(source)
    assert _compare(reused).blockers == (rc._Blocker(rc._Code.REUSE_UNRESOLVED, rc._Party.CLAIM),)
    assert _compare(_receipt(reused_from=""), source=source).blockers == (
        rc._Blocker(rc._Code.REUSE_UNRESOLVED, rc._Party.CLAIM),
    )
    assert _compare(_receipt(reused_from=7), source=source).blockers


def test_reused_claim_resolves_through_its_source() -> None:
    source = _receipt()
    assert _compare(_reused(source), source=source).matches


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.update(run_id="run-other"),
        lambda s: s.update(tree_fingerprint=OTHER_TREE),
        lambda s: s["commands"][0].update(exit_code=1, status="failed"),
        lambda s: s.update(reused_from="run-earlier"),
    ],
)
def test_reuse_with_a_source_that_does_not_fit_stays_unresolved(mutate) -> None:
    source = _receipt()
    reused = _reused(source)
    bad_source = _mutated(source, mutate)
    assert _compare(reused, source=bad_source).blockers == (rc._Blocker(rc._Code.REUSE_UNRESOLVED, rc._Party.CLAIM),)


def test_reuse_with_a_non_mapping_source_stays_unresolved() -> None:
    assert _compare(_reused(_receipt()), source="run-claim").blockers


def test_reuse_alone_is_not_an_observation() -> None:
    source = _receipt()
    reused_observation = _observed(reused_from="run-claim")
    assert rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED) in _compare(source, reused_observation).blockers
    # Even a reused receipt whose content agrees perfectly is not a second observation.
    assert not _compare(source, _reused(source, run_id="run-observed")).matches


def test_the_claims_own_run_is_not_an_observation() -> None:
    source = _receipt()
    assert rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED) in _compare(source, copy.deepcopy(source)).blockers
    reused = _reused(source)
    assert (
        rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED)
        in _compare(reused, copy.deepcopy(source), source=source).blockers
    )
    assert (
        rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED)
        in _compare(reused, copy.deepcopy(reused), source=source).blockers
    )


# Never raises, and alignment with the writer.


@pytest.mark.parametrize(
    "junk",
    [None, 0, "x", [], {}, [None], {"commands": None}, {"commands": [1]}, {"commands": [{}]}, {"commands": [[]]}],
)
def test_junk_input_never_raises_or_matches(junk: Any) -> None:
    for claim, observed in ((junk, _observed()), (_receipt(), junk), (junk, junk)):
        for index in (0, "0", None, -1):
            result = rc._compare_invocation(claim, index, observed, index, claim_sources=[junk])
            assert not result.matches and result.blockers


def test_written_shapes_round_trip_into_a_match() -> None:
    outcomes = {key: 0 for key in rc._COUNT_KEYS}
    outcomes.update(passed=12, skipped=1, no_tests_ran=False)
    assert set(outcomes) == {*rc._COUNT_KEYS, "no_tests_ran"}
    env = verify_receipt_details.inherited_test_env({"PYTEST_ADDOPTS": "-p no:cacheprovider"}, include_py=True)
    command = _command(test_outcomes=outcomes)
    claim = _receipt(commands=[command], inherited_test_env=env)
    observed = _observed(commands=[copy.deepcopy(command)], inherited_test_env=copy.deepcopy(env))
    assert _compare(claim, observed).matches
    assert _compare(
        claim, _observed(commands=[copy.deepcopy(command)], inherited_test_env={"pythonpath_set": False})
    ).blockers == (rc._Blocker(rc._Code.ENV_INCOMPATIBLE),)


def test_env_limit_matches_the_writer() -> None:
    assert rc._ENV_VALUE_LIMIT == verify_receipt_details._ENV_VALUE_LIMIT
    long_value = "y" * (rc._ENV_VALUE_LIMIT + 50)
    written = verify_receipt_details.inherited_test_env({"PYTEST_ADDOPTS": long_value})
    assert len(written["PYTEST_ADDOPTS"]) == rc._ENV_VALUE_LIMIT
    env = _receipt(inherited_test_env=written)
    assert _codes(_compare(env, _observed(inherited_test_env=copy.deepcopy(written)))) == {rc._Code.ENV_UNKNOWN}


def test_status_vocabulary_covers_what_the_writer_can_record() -> None:
    # verification.py records these command statuses. "interrupted" and "rejected" never ran to completion.
    assert set(rc._RUN_STATUSES) | set(rc._NOT_RUN_STATUSES) == {
        "completed",
        "failed",
        "timed_out",
        "busy",
        "rejected",
        "interrupted",
    }


# Selection evidence: inline environment and argv files.


@pytest.mark.parametrize(
    "name", ["PYTEST_ADDOPTS", "pytest_plugins", "PYTHONPATH", "PYTHONHOME", "PY", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"]
)
def test_inline_environment_that_can_select_tests_is_declined_even_when_names_agree(name: str) -> None:
    command = _command(env=[name])
    result = _compare(_receipt(commands=[command]), _observed(commands=[copy.deepcopy(command)]))
    assert _codes(result) == {rc._Code.INLINE_ENV_UNVERIFIABLE}
    assert {blocker.party for blocker in result.blockers} == {rc._Party.CLAIM, rc._Party.OBSERVED}
    only_claim = _compare(_receipt(commands=[command]))
    assert rc._Blocker(rc._Code.INLINE_ENV_UNVERIFIABLE, rc._Party.CLAIM) in only_claim.blockers
    assert not only_claim.matches


def _checkout(root: Any, name: str, *, ini: str = "[pytest]\n", test_a: str = "def test_a(): pass\n") -> str:
    target = (root / name).resolve()
    (target / "tests").mkdir(parents=True)
    (target / "pytest.ini").write_text(ini)
    (target / "tests" / "test_a.py").write_text(test_a)
    return str(target)


CONFIG_ARGV = ["python3", "-m", "pytest", "-c", "pytest.ini", "tests/test_a.py"]


def _written(target: str, run_id: str, **over: Any) -> dict[str, Any]:
    """A receipt whose file hashes come from the real writer helper."""
    from pathlib import Path

    hashes, reason = verify_argv_files.argv_file_hashes(Path(target), [CONFIG_ARGV])
    assert reason is None and hashes is not None
    receipt = _receipt(run_id=run_id, commands=[_command(CONFIG_ARGV)], target=target, argv_file_hashes=hashes)
    receipt["planned_commands"] = [" ".join(CONFIG_ARGV)]
    receipt.update(over)
    return receipt


def test_writer_hashes_agree_across_checkouts_in_different_places(tmp_path: Any) -> None:
    claim = _written(_checkout(tmp_path, "one"), "run-claim")
    observed = _written(_checkout(tmp_path, "two"), "run-observed")
    assert set(claim["argv_file_hashes"]) != set(observed["argv_file_hashes"])
    assert _compare(claim, observed).matches


def test_different_config_content_with_identical_argv_and_counts_does_not_match(tmp_path: Any) -> None:
    claim = _written(_checkout(tmp_path, "one"), "run-claim")
    other = _checkout(tmp_path, "two", ini="[pytest]\naddopts = -k nothing\n")
    result = _compare(claim, _written(other, "run-observed"))
    assert _codes(result) == {rc._Code.ARGV_FILES_MISMATCH}
    assert not result.matches and not result.comparable


def test_different_selected_test_file_content_does_not_match(tmp_path: Any) -> None:
    claim = _written(_checkout(tmp_path, "one"), "run-claim")
    other = _checkout(tmp_path, "two", test_a="def test_a(): assert False\n")
    assert _codes(_compare(claim, _written(other, "run-observed"))) == {rc._Code.ARGV_FILES_MISMATCH}


def test_missing_or_asymmetric_file_evidence_is_unknown(tmp_path: Any) -> None:
    claim = _written(_checkout(tmp_path, "one"), "run-claim")
    observed = _written(_checkout(tmp_path, "two"), "run-observed")
    refused = {**observed, "argv_file_hashes": None}
    absent = {key: value for key, value in observed.items() if key != "argv_file_hashes"}
    for other in (refused, absent):
        result = _compare(claim, other)
        assert result.blockers == (rc._Blocker(rc._Code.ARGV_FILES_UNKNOWN, rc._Party.OBSERVED),)
        assert rc._Blocker(rc._Code.ARGV_FILES_UNKNOWN, rc._Party.CLAIM) in _compare(other, claim).blockers
    fewer = {**observed, "argv_file_hashes": {}}
    assert _codes(_compare(claim, fewer)) == {rc._Code.ARGV_FILES_MISMATCH}


@pytest.mark.parametrize("hashes", ["abc", {"/work/observed/tests/test_a.py": "short"}, {"/x": 1}, {1: "0" * 64}])
def test_malformed_file_evidence_blocks(hashes: Any) -> None:
    result = _compare(observed=_observed(argv_file_hashes=hashes))
    assert rc._Blocker(rc._Code.MALFORMED, rc._Party.OBSERVED) in result.blockers


def test_paths_outside_the_target_stay_absolute() -> None:
    outside = {"/usr/lib/conf.ini": "3" * 64}
    claim = _receipt(argv_file_hashes={**_hashes("/work/claim"), **outside})
    same = _observed(argv_file_hashes={**_hashes("/work/observed"), **outside})
    assert _compare(claim, same).matches
    moved = _observed(argv_file_hashes={**_hashes("/work/observed"), "/opt/conf.ini": "3" * 64})
    assert _codes(_compare(claim, moved)) == {rc._Code.ARGV_FILES_MISMATCH}


# A failed rerun, with the plan the real writer stamps on it.


def _failed(run_id: str = "run-observed", **command_over: Any) -> dict[str, Any]:
    from pathlib import Path

    command = _command(
        status="failed", exit_code=1, test_outcomes={**PASSED, "passed": 11, "failed": 1}, **command_over
    )
    receipt = _receipt(run_id=run_id, commands=[command], target="/work/observed", status="failed")
    receipt["argv_file_hashes"] = _hashes("/work/observed")
    # The failed receipt is blocked, so the engine stamps an unchecked plan.
    receipt["gating"] = {
        "mode": "required_check",
        "plan": {
            "schema_version": verify_gate._PLAN_SCHEMA_VERSION,
            "mode": "not_checked",
            "base_commit": None,
            "snapshot_tree": receipt.get("tree_fingerprint"),
            "required_files": [],
            "missing_files": [],
            "run_argv": [],
        },
    }
    return receipt


def test_the_writer_stamps_a_failure_with_an_empty_unchecked_plan() -> None:
    plan = _failed()["gating"]["plan"]
    assert plan["mode"] == "not_checked" and plan["required_files"] == [] and plan["snapshot_tree"] == TREE


def test_failed_rerun_is_a_real_difference_not_a_blocked_pair() -> None:
    result = _compare(observed=_failed())
    assert result.comparable and not result.matches
    assert result.differences == (rc._Difference.STATUS, rc._Difference.EXIT_CODE, rc._Difference.TEST_OUTCOMES)


def test_failed_claim_against_a_passing_rerun_is_a_difference_too() -> None:
    claim = _failed(run_id="run-claim")
    claim["target"] = "/work/claim"
    claim["argv_file_hashes"] = _hashes("/work/claim")
    result = _compare(claim, _observed())
    assert result.comparable and result.differences == (
        rc._Difference.STATUS,
        rc._Difference.EXIT_CODE,
        rc._Difference.TEST_OUTCOMES,
    )


def test_two_matching_failures_with_unchecked_plans_match() -> None:
    claim = _failed(run_id="run-claim")
    claim["target"] = "/work/claim"
    claim["argv_file_hashes"] = _hashes("/work/claim")
    assert _compare(claim, _failed()).matches


def test_failed_rerun_does_not_hide_unknown_or_different_selection() -> None:
    refused = _failed()
    refused["argv_file_hashes"] = None
    assert _compare(observed=refused).blockers == (rc._Blocker(rc._Code.ARGV_FILES_UNKNOWN, rc._Party.OBSERVED),)
    different = _failed()
    different["argv_file_hashes"] = _hashes("/work/observed", **{"tests/test_a.py": "9" * 64})
    assert _codes(_compare(observed=different)) == {rc._Code.ARGV_FILES_MISMATCH}
    other_argv = _failed()
    other_argv["commands"][0]["argv"] = [*ARGV, "-k", "x"]
    assert _codes(_compare(observed=other_argv)) == {rc._Code.ARGV_MISMATCH}
    selecting = _failed(env=["PYTEST_ADDOPTS"])
    assert _codes(_compare(observed=selecting)) == {rc._Code.INLINE_ENV_UNVERIFIABLE, rc._Code.ENV_INCOMPATIBLE}


def test_selective_plans_that_name_different_files_still_block() -> None:
    observed = _mutated(_observed(), lambda r: r["gating"]["plan"].update(required_files=["tests/test_a.py"]))
    assert _codes(_compare(observed=observed)) == {rc._Code.PLAN_FILES_MISMATCH}


def test_a_plan_on_one_side_only_is_unknown() -> None:
    observed = _observed()
    del observed["gating"]
    assert rc._Code.PLAN_FILES_UNKNOWN in _codes(_compare(observed=observed))
    claim = _receipt()
    del claim["gating"]
    assert _codes(_compare(claim)) == {rc._Code.PLAN_FILES_UNKNOWN, rc._Code.ENV_UNKNOWN}


def test_failed_run_without_parsed_outcomes_differs_on_status_but_equal_status_blocks() -> None:
    crashed = _failed()
    crashed["commands"][0]["test_outcomes"] = None
    result = _compare(observed=crashed)
    assert result.comparable and result.differences == (rc._Difference.STATUS, rc._Difference.EXIT_CODE)
    claim = _failed(run_id="run-claim")
    claim["target"] = "/work/claim"
    claim["argv_file_hashes"] = _hashes("/work/claim")
    claim["commands"][0]["test_outcomes"] = None
    equal = _compare(claim, crashed)
    assert _codes(equal) == {rc._Code.OUTCOMES_MISSING} and not equal.comparable


# Run ids and stable trees.


@pytest.mark.parametrize("run_id", [None, "", "   ", 7])
def test_executed_sides_need_a_nonblank_run_id(run_id: Any) -> None:
    assert (
        rc._Blocker(rc._Code.RUN_ID_UNKNOWN, rc._Party.OBSERVED) in _compare(observed=_observed(run_id=run_id)).blockers
    )
    assert rc._Blocker(rc._Code.RUN_ID_UNKNOWN, rc._Party.CLAIM) in _compare(_receipt(run_id=run_id)).blockers


def test_the_observed_run_id_is_compared_without_surrounding_space() -> None:
    claim = _receipt(run_id="run-claim")
    assert (
        rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED) in _compare(claim, _observed(run_id=" run-claim ")).blockers
    )


def test_a_reuse_envelope_is_never_an_executed_claim_or_observation() -> None:
    source = _receipt()
    envelope = _reused(source)
    assert envelope["tree_stable"] is None
    # Supplied as an observation it is both reused and unstable.
    assert {b.code for b in _compare(source, envelope).blockers} >= {rc._Code.NOT_FRESH, rc._Code.STABILITY_UNKNOWN}
    # Resolved as a claim, the evidence comes from the executed original and only that.
    assert _compare(envelope, source=[source]).matches


# Reuse chains.


def _chain(hops: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    original = _receipt(run_id="run-0")
    receipts = [original]
    for number in range(1, hops + 1):
        receipts.append(_reused(receipts[-1], run_id=f"run-{number}"))
    return receipts[-1], receipts


def test_reused_claim_resolves_through_a_chain_of_reuses() -> None:
    claim, receipts = _chain(3)
    assert _compare(claim, source=receipts).matches
    assert _compare(claim, source=list(reversed(receipts))).matches


def test_chain_members_are_never_a_fresh_observation() -> None:
    claim, receipts = _chain(2)
    for member in receipts:
        observed = copy.deepcopy(member)
        assert (
            rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED) in _compare(claim, observed, source=receipts).blockers
        )
    renamed = _observed(run_id="run-1")
    assert rc._Blocker(rc._Code.NOT_FRESH, rc._Party.OBSERVED) in _compare(claim, renamed, source=receipts).blockers


def _unresolved(result: rc._Comparison) -> bool:
    return result.blockers == (rc._Blocker(rc._Code.REUSE_UNRESOLVED, rc._Party.CLAIM),)


def test_chain_with_a_missing_link_is_refused() -> None:
    claim, receipts = _chain(3)
    assert _unresolved(_compare(claim, source=[receipts[0], receipts[1]]))
    assert _unresolved(_compare(claim, source=[]))


def test_chain_cycle_is_refused() -> None:
    claim, receipts = _chain(2)
    receipts[0]["reused_from"] = "run-2"
    assert _unresolved(_compare(claim, source=receipts))
    selfish = _reused(_receipt(), run_id="run-self")
    selfish["reused_from"] = "run-self"
    assert _unresolved(_compare(selfish, source=[selfish]))


def test_ambiguous_source_run_ids_are_refused() -> None:
    claim, receipts = _chain(2)
    assert _unresolved(_compare(claim, source=[*receipts, copy.deepcopy(receipts[1])]))
    assert _unresolved(_compare(claim, source=[*receipts, copy.deepcopy(receipts[0])]))


def test_chain_depth_is_bounded() -> None:
    claim, receipts = _chain(rc._MAX_REUSE_HOPS)
    assert _compare(claim, source=receipts).matches
    claim, receipts = _chain(rc._MAX_REUSE_HOPS + 1)
    assert _unresolved(_compare(claim, source=receipts))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r[1].update(tree_fingerprint=OTHER_TREE),
        lambda r: r[1]["commands"][0].update(argv=[*ARGV, "-x"]),
        lambda r: r[1].update(planned_commands=["other"]),
        lambda r: r[1].update(argv_file_hashes=_hashes("/work/claim", **{"tests/test_a.py": "8" * 64})),
        lambda r: r[1].update(inherited_test_env={"pythonpath_set": True}),
        lambda r: r[0].update(status="failed"),
        lambda r: r[1].update(status="failed"),
        lambda r: r[2].update(tree_stable=True),
        lambda r: r[2].update(run_id=""),
        lambda r: r[1].update(reused_from=""),
    ],
)
def test_chain_links_must_fit_exactly(mutate) -> None:
    claim, receipts = _chain(2)
    mutate(receipts)
    claim = receipts[-1]
    assert _unresolved(_compare(claim, source=receipts))


def test_original_of_a_chain_must_have_executed_on_a_stable_tree() -> None:
    claim, receipts = _chain(2)
    receipts[0]["tree_stable"] = None
    result = _compare(claim, source=receipts)
    assert result.blockers == (rc._Blocker(rc._Code.STABILITY_UNKNOWN, rc._Party.CLAIM),)
    claim, receipts = _chain(1)
    receipts[0]["run_id"] = " "
    assert _unresolved(_compare(claim, source=receipts))


def test_reused_claim_difference_is_reported_from_the_executed_original() -> None:
    claim, receipts = _chain(2)
    result = _compare(claim, _failed(), source=receipts)
    assert result.comparable and rc._Difference.STATUS in result.differences


def test_non_list_sources_resolve_nothing() -> None:
    claim, receipts = _chain(1)
    assert _unresolved(rc._compare_invocation(claim, 0, _observed(), 0, claim_sources=receipts[0]))
    assert _unresolved(rc._compare_invocation(claim, 0, _observed(), 0, claim_sources="run-0"))
    assert _unresolved(rc._compare_invocation(claim, 0, _observed(), 0, claim_sources=[None, 3, "x"]))
