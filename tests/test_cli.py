"""Tests for the command line interface."""

from __future__ import annotations

import argparse
from typing import Any

import pytest

from mreg_cli.cli import Command
from mreg_cli.types import Flag


def callback(_: argparse.Namespace) -> None:
    """No-op command callback."""


def build_command(flags: list[Flag]) -> Command:
    """Build a root command with a single command using the given flags."""
    root = Command(argparse.ArgumentParser(prog="test"), [], "")
    root.add_command(
        prog="test",
        description="Test command.",
        callback=callback,
        flags=flags,
    )
    return root


@pytest.mark.parametrize(
    "default",
    [
        pytest.param(None, id="None"),
        pytest.param(False, id="False"),
        pytest.param(0, id="0"),
        pytest.param("", id="empty-string"),
        pytest.param([], id="empty-list"),
        pytest.param({}, id="empty-dict"),
    ],
)
def test_completer_add_command_flag_falsey_default(default: Any) -> None:
    """Test that the completer correctly adds a command whose flags have falsey default values."""
    root = build_command([Flag("-flag", default=default)])

    args = root.parser.parse_args(["test"])

    assert args.flag == default
