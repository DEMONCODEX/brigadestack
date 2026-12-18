"""RED regression tests for issue 266 work-status memory churn."""

from __future__ import annotations


from tests.issue266_fixture import (
    build_fleet_workspace,
    seed_fleet_repo_dirs,
)


def _counting_wrapper(original, counter: dict[str, int], key: str):
    def wrapped(*args, **kwargs):
        counter[key] += 1
        return original(*args, **kwargs)

    return wrapped


def test_seed_fleet_repo_dirs_preserves_explicit_empty_ids(tmp_path):
    target = tmp_path / "empty-fleet"

    assert seed_fleet_repo_dirs(target, []) == []
    assert not (target / "fixtures" / "repos").exists()


def test_build_fleet_workspace_rejects_nonempty_target(tmp_path):
    target = tmp_path / "occupied"
    target.mkdir()
    marker = target / "keep.txt"
    marker.write_text("do not overwrite\n")

    try:
        build_fleet_workspace(target)
    except ValueError as exc:
        assert "empty" in str(exc)
    else:
        raise AssertionError("expected a non-empty benchmark target to be rejected")

    assert marker.read_text() == "do not overwrite\n"
