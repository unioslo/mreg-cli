"""Tests for nested command registries and hidden aliases."""

from __future__ import annotations

import argparse
from typing import Any

import pytest
from inline_snapshot import snapshot

from mreg_cli.cli import Command, cli
from mreg_cli.commands.base import BaseCommand, register_commands
from mreg_cli.commands.registry import CommandRegistry
from mreg_cli.exceptions import InternalError
from mreg_cli.types import Flag


def callback(_: argparse.Namespace) -> None:
    """No-op command callback."""


def build_cli(registry: CommandRegistry, name: str) -> Command:
    """Register `registry` as top-level command `name` under a fresh root CLI.

    The command vocabulary (names, aliases, flags) lives in the registry the
    caller built; this helper only wires up the root CLI.
    """

    class Commands(BaseCommand):
        def __init__(self, cli: Any) -> None:
            super().__init__(cli, registry, name, f"{name} commands.", name)

    root = Command(argparse.ArgumentParser(prog="test"), [], "")
    register_commands(root, [Commands])
    return root


class TestHiddenAliases:
    """A tree with nested groups and hidden aliases.

    Registers one command, `x policy attribute list <name>`, with two hidden
    aliases: `x policy_attribute_list` (beside the groups) and
    `x legacy attribute_list` (through an ad-hoc group).
    """

    ALIAS = "x policy_attribute_list"
    AD_HOC_ALIAS = "x legacy attribute_list"

    PATHS = [
        pytest.param(["x", "policy", "attribute", "list", "foo"], id="nested groups"),
        pytest.param(ALIAS.split() + ["foo"], id="alias"),
        pytest.param(AD_HOC_ALIAS.split() + ["foo"], id="ad-hoc group"),
    ]

    def setup_method(self) -> None:
        """Build the tree described in the class docstring."""
        registry = CommandRegistry()
        attribute = registry.group("policy", "Manage policies.").group(
            "attribute", "Manage attributes."
        )
        attribute.register_command(
            prog="list",
            description="List attributes",
            aliases=[self.ALIAS, self.AD_HOC_ALIAS],
            flags=[Flag("name", description="Name")],
        )(callback)
        self.root = build_cli(registry, "x")

    @pytest.mark.parametrize("argv", PATHS)
    def test_invocation_paths_resolve(self, argv: list[str]) -> None:
        """Every invocation path dispatches to the command with its arguments."""
        ns = self.root.parser.parse_args(argv)
        assert ns.func is callback
        assert ns.name == "foo"

    def test_help_shows_only_visible_commands(self) -> None:
        """Hidden aliases and ad-hoc groups are omitted from help output."""
        x = self.root.children["x"]
        help_text = x.parser.format_help()
        assert "policy" in help_text
        assert "policy_attribute_list" not in help_text
        assert "legacy" not in help_text

    def test_completion_suggests_only_visible_commands(self) -> None:
        """Hidden aliases and ad-hoc groups are omitted from completions."""
        assert [c.text for c in self.root.complete("pol", ["x", "pol"])] == ["policy"]
        assert [c.text for c in self.root.complete("", ["x"])] == ["policy"]


class TestAliasRegistration:
    """Registering aliases: missing segments are created ad-hoc, empty aliases rejected."""

    @staticmethod
    def build(alias: str) -> Command:
        """Build a tree whose single command carries `alias`."""
        registry = CommandRegistry()
        registry.group("policy", "Manage policies.").register_command(
            prog="list", description="List policies", aliases=[alias]
        )(callback)
        return build_cli(registry, "x")

    def test_unknown_toplevel_creates_hidden_group(self) -> None:
        """An alias with an unknown top-level segment creates a hidden ad-hoc group."""
        root = self.build("no_such_toplevel policy_attribute_list")
        toplevel = root.children["no_such_toplevel"]
        assert toplevel.hidden
        assert toplevel.children["policy_attribute_list"].hidden
        ns = root.parser.parse_args(["no_such_toplevel", "policy_attribute_list"])
        assert ns.func is callback

    def test_single_segment_creates_hidden_command(self) -> None:
        """A single-segment alias creates a hidden ad-hoc top-level command."""
        root = self.build("policy_attribute_list")
        assert root.children["policy_attribute_list"].hidden
        ns = root.parser.parse_args(["policy_attribute_list"])
        assert ns.func is callback

    def test_empty_alias_is_rejected(self) -> None:
        """An empty alias raises an error."""
        with pytest.raises(InternalError) as exc_info:
            self.build("")
        assert exc_info.exconly() == snapshot(
            "mreg_cli.exceptions.InternalError: Empty alias for command 'list'"
        )

    def test_whitespace_alias_is_rejected(self) -> None:
        """An alias with only whitespace raises an error."""
        with pytest.raises(InternalError) as exc_info:
            self.build("  ")
        assert exc_info.exconly() == snapshot(
            "mreg_cli.exceptions.InternalError: Empty alias for command 'list'"
        )


# Renamed command names kept as hidden aliases, from the changelog.
# Each pair maps the old shipped name to the new name; both must dispatch
# to the same callback.
RENAMED_COMMANDS = [
    # host
    ("host add", "host create"),
    ("host remove", "host delete"),
    ("host find", "host list"),
    ("host set_comment", "host comment set"),
    ("host add_contact", "host contact add"),
    ("host remove_contact", "host contact remove"),
    ("host set_contact", "host contact set"),
    ("host unset_contact", "host contact unset"),
    ("host a_add", "host a add"),
    ("host a_change", "host a change"),
    ("host a_move", "host a move"),
    ("host a_remove", "host a remove"),
    ("host a_show", "host a show"),
    ("host aaaa_add", "host aaaa add"),
    ("host aaaa_change", "host aaaa change"),
    ("host aaaa_move", "host aaaa move"),
    ("host aaaa_remove", "host aaaa remove"),
    ("host aaaa_show", "host aaaa show"),
    ("host cname_add", "host cname add"),
    ("host cname_remove", "host cname remove"),
    ("host cname_replace", "host cname replace"),
    ("host cname_show", "host cname show"),
    ("host hinfo_add", "host hinfo add"),
    ("host hinfo_remove", "host hinfo remove"),
    ("host hinfo_show", "host hinfo show"),
    ("host loc_add", "host loc add"),
    ("host loc_remove", "host loc remove"),
    ("host loc_show", "host loc show"),
    ("host mx_add", "host mx add"),
    ("host mx_remove", "host mx remove"),
    ("host mx_show", "host mx show"),
    ("host naptr_add", "host naptr add"),
    ("host naptr_remove", "host naptr remove"),
    ("host naptr_show", "host naptr show"),
    ("host ptr_add", "host ptr add"),
    ("host ptr_change", "host ptr change"),
    ("host ptr_remove", "host ptr remove"),
    ("host ptr_show", "host ptr show"),
    ("host srv_add", "host srv add"),
    ("host srv_remove", "host srv remove"),
    ("host srv_show", "host srv show"),
    ("host sshfp_add", "host sshfp add"),
    ("host sshfp_remove", "host sshfp remove"),
    ("host sshfp_show", "host sshfp show"),
    ("host ttl_remove", "host ttl remove"),
    ("host ttl_set", "host ttl set"),
    ("host ttl_show", "host ttl show"),
    ("host txt_add", "host txt add"),
    ("host txt_remove", "host txt remove"),
    ("host txt_show", "host txt show"),
    ("host bacnetid_add", "host bacnetid add"),
    ("host bacnetid_remove", "host bacnetid remove"),
    ("host bacnetid_list", "host bacnetid list"),
    # network
    ("network find", "network list"),
    ("network remove", "network delete"),
    ("network set_category", "network category set"),
    ("network set_description", "network description set"),
    ("network set_dns_delegated", "network dns_delegated set"),
    ("network set_frozen", "network frozen set"),
    ("network set_location", "network location set"),
    ("network set_reserved", "network reserved set"),
    ("network set_vlan", "network vlan set"),
    ("network set_max_communities", "network max_communities set"),
    ("network unset_dns_delegated", "network dns_delegated unset"),
    ("network unset_frozen", "network frozen unset"),
    ("network unset_max_communities", "network max_communities unset"),
    ("network add_excluded_range", "network excluded_range add"),
    ("network remove_excluded_range", "network excluded_range remove"),
    ("network list_excluded_ranges", "network excluded_range list"),
    ("network list_used_addresses", "network address used"),
    ("network list_unused_addresses", "network address unused"),
    ("network policy_add", "network policy add"),
    ("network policy_create", "network policy create"),
    ("network policy_delete", "network policy delete"),
    ("network policy_info", "network policy info"),
    ("network policy_list", "network policy list"),
    ("network policy_rename", "network policy rename"),
    ("network policy_remove", "network policy remove"),
    ("network policy_set_description", "network policy description set"),
    ("network policy_set_pattern", "network policy pattern set"),
    ("network policy_unset_pattern", "network policy pattern unset"),
    ("network policy_attribute_add", "network policy attribute add"),
    ("network policy_attribute_create", "network policy attribute create"),
    ("network policy_attribute_delete", "network policy attribute delete"),
    ("network policy_attribute_info", "network policy attribute info"),
    ("network policy_attribute_list", "network policy attribute list"),
    ("network policy_attribute_remove", "network policy attribute remove"),
    ("network policy_attribute_set_description", "network policy attribute description set"),
    ("network community_create", "network community create"),
    ("network community_delete", "network community delete"),
    ("network community_info", "network community info"),
    ("network community_list", "network community list"),
    ("network community_rename", "network community rename"),
    ("network community_set_description", "network community description set"),
    ("network community_host_add", "network community host add"),
    ("network community_host_remove", "network community host remove"),
    # zone
    ("zone delegation_create", "zone delegation create"),
    ("zone delegation_delete", "zone delegation delete"),
    ("zone delegation_list", "zone delegation list"),
    ("zone delegation_comment_set", "zone delegation comment set"),
    ("zone delegation_comment_remove", "zone delegation comment unset"),
    ("zone set_ns", "zone ns set"),
    ("zone set_soa", "zone soa set"),
    ("zone set_default_ttl", "zone default_ttl set"),
    # group
    ("group list", "group member list"),
    ("group group_add", "group group add"),
    ("group group_remove", "group group remove"),
    ("group host_add", "group host add"),
    ("group host_remove", "group host remove"),
    ("group host_list", "group host list"),
    ("group owner_add", "group owner add"),
    ("group owner_remove", "group owner remove"),
    ("group set_description", "group description set"),
    # policy
    ("policy atom_create", "policy atom create"),
    ("policy atom_delete", "policy atom delete"),
    ("policy atom_history", "policy atom history"),
    ("policy list_atoms", "policy atom list"),
    ("policy role_create", "policy role create"),
    ("policy role_delete", "policy role delete"),
    ("policy role_history", "policy role history"),
    ("policy list_roles", "policy role list"),
    ("policy add_atom", "policy role atom add"),
    ("policy remove_atom", "policy role atom remove"),
    ("policy list_members", "policy role atom list"),
    ("policy host_add", "policy role host add"),
    ("policy host_remove", "policy role host remove"),
    ("policy list_hosts", "policy role host list"),
    ("policy label_add", "policy role label add"),
    ("policy label_remove", "policy role label remove"),
    ("policy host_list", "policy host list"),
    ("policy host_copy", "policy host copy"),
    ("policy set_description", "policy description set"),
    # label
    ("label add", "label create"),
    ("label remove", "label delete"),
    ("label set_description", "label description set"),
    # permission
    ("permission network_list", "permission network list"),
    ("permission network_add", "permission network add"),
    ("permission network_remove", "permission network remove"),
    ("permission label_add", "permission label add"),
    ("permission label_remove", "permission label remove"),
    # help
    ("help clear_history", "help history clear"),
]


def resolve(path: str) -> Command:
    """Return the command at `path` in the root CLI command tree."""
    command: Command = cli
    for segment in path.split():
        command = command.children[segment]
    return command


@pytest.mark.parametrize(("old", "new"), RENAMED_COMMANDS)
def test_renamed_command_resolves_to_new_command(old: str, new: str) -> None:
    """Test that a renamed command resolves to the same callback as its new name."""
    old_func = resolve(old).parser.get_default("func")
    assert old_func is resolve(new).parser.get_default("func")
