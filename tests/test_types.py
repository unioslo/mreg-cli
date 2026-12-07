from __future__ import annotations

from typing import Any

import pytest
from inline_snapshot import snapshot

from mreg_cli.types import Flag, LogLevel


def test_loglevel_as_int() -> None:
    """Test that all LogLevel members have an integer representation."""
    for level in list(LogLevel):
        # Ensure as_int() implements all levels
        assert level.as_int() is not None

    # Snapshot so we can see if any values are changed
    assert [lvl.as_int() for lvl in list(LogLevel)] == snapshot([10, 20, 30, 40, 50])


@pytest.mark.parametrize("default", [None, False, 0, "", [], {}])
def test_flag_falsey_default(default: Any) -> None:
    """Test that falsey default values are handled correctly in the Flag type itself."""
    # NOTE: Sanity test only. The actual consumption of the default value
    # happens in `mreg_cli.cli.Command.add_command()`!
    flag = Flag("test", default=default)
    assert flag.default == default
