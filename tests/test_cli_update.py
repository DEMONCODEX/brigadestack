"""CLI wiring tests for ``brigade update``."""

from __future__ import annotations

import pytest

from brigade import cli


def test_update_rejects_unknown_channel():
    with pytest.raises(SystemExit) as exc:
        cli.main(["update", "--channel", "nightly"])
    assert exc.value.code == 2
