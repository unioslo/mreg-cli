"""Tests for the command line interface."""

from __future__ import annotations

import argparse
from typing import Any

import pytest
from prompt_toolkit.completion import CompleteEvent
from prompt_toolkit.document import Document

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


@pytest.mark.parametrize(
    "line,expected",
    [
        ("test foo-", []),
        ("test -comment some-", []),
        ("test -", [("force", 0), ("comment", 0)]),
        ("test -fo", [("force", -2)]),
        ("test -comment foo-bar -", [("force", 0)]),
    ],
)
def test_flag_completions(line: str, expected: list[tuple[str, int]]) -> None:
    """Only a hyphen at the start of a word should trigger flag completion."""
    root = build_command([Flag("-force"), Flag("-comment")])

    completions = root.get_completions(Document(line), CompleteEvent())

    assert [(c.text, c.start_position) for c in completions] == expected
