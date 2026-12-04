"""Parse Active Directory export data into identity graph nodes and edges."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Union

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


def parse_ad_users(data: Union[str, Path, list[dict]], domain: str = "corp.test") -> list[Node]:
    """Parse AD user export (JSON list or CSV) into Node objects."""
    records = _load_records(data)
    nodes = []
    for rec in records:
        sam = rec.get("sAMAccountName", rec.get("samaccountname", rec.get("username", "")))
        if not sam:
            continue
        node = Node(
            id=f"user:{sam.lower()}@{domain}",
            name=sam,
            node_type=NodeType.USER,
            domain=domain,
            enabled=_parse_bool(rec.get("Enabled", rec.get("enabled", "true"))),
            properties={
                "dn": rec.get("distinguishedName", rec.get("dn", "")),
                "spn": rec.get("servicePrincipalName", rec.get("spn", "")),
                "admin_count": int(rec.get("adminCount", rec.get("admin_count", 0)) or 0),
                "password_last_set": rec.get("pwdLastSet", rec.get("password_last_set", "")),
                "last_logon": rec.get("lastLogon", rec.get("last_logon", "")),
                "delegation": rec.get("msDS-AllowedToDelegateTo", rec.get("delegation", "")),
                "unconstrained_delegation": _parse_bool(
                    rec.get("TrustedForDelegation", rec.get("unconstrained_delegation", "false"))
                ),
            },
        )
        nodes.append(node)
    return nodes


def parse_ad_groups(data: Union[str, Path, list[dict]], domain: str = "corp.test") -> tuple[list[Node], list[Edge]]:
    """Parse AD group membership export into Nodes and MemberOf edges."""
    records = _load_records(data)
    nodes = []
    edges = []
    seen_groups: set[str] = set()

    for rec in records:
        group_name = rec.get("GroupName", rec.get("group_name", rec.get("group", "")))
        member = rec.get("Member", rec.get("member", rec.get("username", "")))
        if not group_name or not member:
            continue

        group_id = f"group:{group_name.lower()}@{domain}"
        member_id = f"user:{member.lower()}@{domain}"

        if group_id not in seen_groups:
            nodes.append(Node(
                id=group_id,
                name=group_name,
                node_type=NodeType.GROUP,
                domain=domain,
            ))
            seen_groups.add(group_id)

        edges.append(Edge(
            source_id=member_id,
            target_id=group_id,
            edge_type=EdgeType.MEMBER_OF,
        ))

    return nodes, edges


def parse_ad_computers(data: Union[str, Path, list[dict]], domain: str = "corp.test") -> list[Node]:
    """Parse AD computer objects."""
    records = _load_records(data)
    nodes = []
    for rec in records:
        name = rec.get("Name", rec.get("name", rec.get("hostname", "")))
        if not name:
            continue
        nodes.append(Node(
            id=f"computer:{name.lower()}@{domain}",
            name=name,
            node_type=NodeType.COMPUTER,
            domain=domain,
            enabled=_parse_bool(rec.get("Enabled", rec.get("enabled", "true"))),
            properties={
                "os": rec.get("OperatingSystem", rec.get("os", "")),
                "unconstrained_delegation": _parse_bool(
                    rec.get("TrustedForDelegation", rec.get("unconstrained_delegation", "false"))
                ),
            },
        ))
    return nodes


def build_ad_graph(
    users_data: Union[str, Path, list[dict]],
    groups_data: Union[str, Path, list[dict]],
    domain: str = "corp.test",
    computers_data: Union[str, Path, list[dict], None] = None,
) -> IdentityGraph:
    """Build a complete AD identity graph from user, group, and optionally computer data."""
    graph = IdentityGraph()

    users = parse_ad_users(users_data, domain)
    for u in users:
        graph.add_node(u)

    group_nodes, membership_edges = parse_ad_groups(groups_data, domain)
    for g in group_nodes:
        graph.add_node(g)
    for e in membership_edges:
        graph.add_edge(e)

    if computers_data:
        computers = parse_ad_computers(computers_data, domain)
        for c in computers:
            graph.add_node(c)

    for node in users:
        spn = node.properties.get("spn", "")
        if spn:
            graph.add_edge(Edge(
                source_id=node.id,
                target_id=node.id,
                edge_type=EdgeType.HAS_SPN,
                properties={"spn": spn},
            ))

        if node.properties.get("unconstrained_delegation"):
            graph.add_edge(Edge(
                source_id=node.id,
                target_id=node.id,
                edge_type=EdgeType.ALLOWED_TO_DELEGATE,
                properties={"type": "unconstrained"},
            ))

    graph.mark_high_value_targets()
    return graph


def _load_records(data: Union[str, Path, list[dict]]) -> list[dict]:
    """Load records from JSON string, file path, or list of dicts."""
    if isinstance(data, list):
        return data
    if isinstance(data, Path):
        text = data.read_text(encoding="utf-8")
    else:
        text = data
        path = Path(data)
        if path.exists():
            text = path.read_text(encoding="utf-8")

    text = text.strip()
    if text.startswith("[") or text.startswith("{"):
        parsed = json.loads(text)
        return parsed if isinstance(parsed, list) else [parsed]

    reader = csv.DictReader(io.StringIO(text))
    return list(reader)


def _parse_bool(val: Union[str, bool, int]) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    return str(val).lower() in ("true", "1", "yes")
