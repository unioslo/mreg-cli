"""Permission commands for mreg_cli."""

from __future__ import annotations

import argparse
from typing import Any

from mreg_api.models import NetworkOrIP

from mreg_cli.client import get_client
from mreg_cli.commands.base import BaseCommand
from mreg_cli.commands.registry import CommandRegistry
from mreg_cli.exceptions import EntityAlreadyExists, EntityNotFound
from mreg_cli.outputmanager import OutputManager
from mreg_cli.types import Flag, QueryParams
from mreg_cli.utilities.shared import convert_wildcard_to_regex

command_registry = CommandRegistry()
network = command_registry.group(
    "network", "Manage network permissions.", "Manage network permissions"
)
label = command_registry.group("label", "Manage permission labels.", "Manage permission labels")


class PermissionCommands(BaseCommand):
    """Permission commands for the CLI."""

    def __init__(self, cli: Any) -> None:
        """Initialize the permission commands."""
        super().__init__(
            cli, command_registry, "permission", "Manage permission.", "Manage permission"
        )


@network.register_command(
    prog="list",
    aliases=["permission network_list"],
    description="List permissions for networks",
    short_desc="List permissions for networks",
    flags=[
        Flag(
            "-group",
            description="Group with access (supports wildcards)",
            metavar="GROUP",
        ),
        Flag("-range", description="Network range", metavar="RANGE"),
    ],
)
def network_list(args: argparse.Namespace) -> None:
    """List permissions for networks.

    :param args: argparse.Namespace (group, range)
    """
    client = get_client()

    params: QueryParams = {"ordering": "range,group"}
    if args.group is not None:
        param, value = convert_wildcard_to_regex("group", args.group)
        params[param] = value

    permissions = client.permission.list(limit=None, **params)

    permission_list = []
    if args.range is not None:
        argnetwork = NetworkOrIP.parse_or_raise(args.range, mode="network")

        for permission in permissions:
            permnet = permission.range
            if permnet.version != argnetwork.version:
                continue  # no warning if the networks are not comparable
            if argnetwork.supernet_of(permnet):  # pyright: ignore[reportArgumentType] # guaranteed to be the same version
                permission_list.append(permission)
    else:
        permission_list = permissions

    if not permission_list:
        raise EntityNotFound("No permissions found")

    output: list[dict[str, str]] = []
    labelnames: dict[int, str] = {}

    for label in client.label.list(ordering="name"):
        labelnames[label.id] = label.name

    for permission in permission_list:
        perm_data: dict[str, str] = {}
        row_labels: list[str] = [labelnames[label] for label in permission.labels]
        perm_data["labels"] = ", ".join(row_labels)
        perm_data["range"] = str(permission.range)
        perm_data["group"] = permission.group
        perm_data["regex"] = permission.regex
        output.append(perm_data)

    OutputManager().add_formatted_table(
        ("Range", "Group", "Regex", "Labels"),
        ("range", "group", "regex", "labels"),
        output,
    )


@network.register_command(
    prog="add",
    aliases=["permission network_add"],
    description="Add permission for network",
    short_desc="Add permission for network",
    flags=[
        Flag("range", description="Network range", metavar="RANGE"),
        Flag("group", description="Group with access", metavar="GROUP"),
        Flag("regex", description="Regular expression", metavar="REGEX"),
    ],
)
def network_add(args: argparse.Namespace) -> None:
    """Add permission for network.

    :param args: argparse.Namespace (range, group, regex)
    """
    group: str = args.group
    range_: str = args.range
    regex: str = args.regex

    client = get_client()

    NetworkOrIP.parse_or_raise(range_, mode="network")

    existing = client.permission.get_by_triplet(group, range_, regex, required=False)
    if existing:
        raise EntityAlreadyExists(
            f"Permission already exists for group={group!r}, range={range_!r}, regex={regex!r}."
        )

    perm = client.permission.create(group=group, range=range_, regex=regex)
    OutputManager().add_ok(f"Added permission to {perm.range}")


@network.register_command(
    prog="remove",
    aliases=["permission network_remove"],
    description="Remove permission for network",
    short_desc="Remove permission for network",
    flags=[
        Flag("range", description="Network range", metavar="RANGE"),
        Flag("group", description="Group with access", metavar="GROUP"),
        Flag("regex", description="Regular expression", metavar="REGEX"),
    ],
)
def network_remove(args: argparse.Namespace) -> None:
    """Remove permission for networks.

    :param args: argparse.Namespace (range, group, regex)
    """
    client = get_client()

    permission = client.permission.get_by_triplet(args.group, args.range, args.regex)
    client.permission.delete(permission)
    OutputManager().add_ok(f"Removed permission for {args.range}")


@label.register_command(
    prog="add",
    aliases=["permission label_add"],
    description="Add a label to a permission",
    short_desc="Add label",
    flags=[
        Flag("range", description="Network range", metavar="RANGE"),
        Flag("group", description="Group with access", metavar="GROUP"),
        Flag("regex", description="Regular expression", metavar="REGEX"),
        Flag("label", description="The label you want to add", metavar="LABEL"),
    ],
)
def add_label_to_permission(args: argparse.Namespace) -> None:
    """Add a label to a permission triplet.

    :param args: argparse.Namespace (range, group, regex, label)
    """
    client = get_client()

    permission = client.permission.get_by_triplet(args.group, args.range, args.regex)
    client.permission.add_label(permission, args.label)
    OutputManager().add_ok(f"Added the label {args.label!r} to the permission.")


@label.register_command(
    prog="remove",
    aliases=["permission label_remove"],
    description="Remove a label from a permission",
    short_desc="Remove label",
    flags=[
        Flag("range", description="Network range", metavar="RANGE"),
        Flag("group", description="Group with access", metavar="GROUP"),
        Flag("regex", description="Regular expression", metavar="REGEX"),
        Flag("label", description="The label you want to remove", metavar="LABEL"),
    ],
)
def remove_label_from_permission(args: argparse.Namespace) -> None:
    """Remove a label from a permission.

    :param args: argparse.Namespace (range, group, regex, label)
    """
    client = get_client()

    permission = client.permission.get_by_triplet(args.group, args.range, args.regex)
    client.permission.remove_label(permission, args.label)
    OutputManager().add_ok(f"Removed the label {args.label!r} from the permission.")
