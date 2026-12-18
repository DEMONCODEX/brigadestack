"""Tests for the canonical brigade.budgets source of truth."""

from __future__ import annotations


from brigade import budgets


def test_bootstrap_flat_limit_invariant():
    # soft < hard < ceiling, so the auditor always has headroom below truncation.
    assert (
        budgets.DEFAULT_BOOTSTRAP_SOFT_LIMIT
        < budgets.DEFAULT_BOOTSTRAP_HARD_LIMIT
        < budgets.BOOTSTRAP_HARD_LIMIT_CEILING
    )


def test_per_file_budgets_stay_within_ceiling():
    for name, budget in budgets.BOOTSTRAP_BUDGETS.items():
        assert budget <= budgets.BOOTSTRAP_HARD_LIMIT_CEILING, name


def test_thresholds_match_the_design_examples():
    assert budgets.threshold(4000, budgets.ACT_AT_PERCENT) == 3400
    assert budgets.threshold(4000, budgets.TRIM_TO_PERCENT) == 2800
    assert budgets.threshold(12_000, budgets.TRIM_TO_PERCENT) == 8400
    assert budgets.threshold(20_000, budgets.ACT_AT_PERCENT) == 17_000


def test_limit_for_takes_the_smallest_cap_and_names_it():
    caps = [("loader:openclaw:defaults-max-chars", 40_000), ("loader:openclaw:user-md-fixed-cap", 4000)]
    assert budgets.limit_for(8000, "target:table", caps) == (4000, "loader:openclaw:user-md-fixed-cap")
    assert budgets.limit_for(12_000, "target:table", caps[:1]) == (12_000, "target:table")
    assert budgets.limit_for(20_000, "target:default", []) == (20_000, "target:default")
    # A tie goes to the loader, since a harness enforces it.
    assert budgets.limit_for(4000, "target:config", caps[1:]) == (4000, "loader:openclaw:user-md-fixed-cap")


def test_limit_for_breaks_a_tie_between_loader_caps_by_the_smaller_label():
    tied = [("loader:b", 4000), ("loader:a", 4000)]
    assert budgets.limit_for(20_000, "target:default", tied) == (4000, "loader:a")
    assert budgets.limit_for(20_000, "target:default", tied[::-1]) == (4000, "loader:a")
