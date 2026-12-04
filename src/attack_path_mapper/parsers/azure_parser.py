"""Parse Azure/Entra ID role assignments and app registrations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Union

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


_HIGH_VALUE_ROLES = {
    "global administrator",
    "privileged role administrator",
    "application administrator",
    "cloud application administrator",
    "exchange administrator",
    "sharepoint administrator",
    "user access administrator",
}


def parse_azure_roles(data: Union[str, Path, list[dict]], tenant: str = "contoso.test") -> IdentityGraph:
    """Parse Azure/Entra role assignment export into an identity graph."""
    records = _load_json(data)
    graph = IdentityGraph()

    seen_roles: set[str] = set()
    seen_principals: set[str] = set()

    for rec in records:
        role_name = rec.get("roleName", rec.get("role_name", ""))
        principal_name = rec.get("principalName", rec.get("principal_name", ""))
        principal_type = rec.get("principalType", rec.get("principal_type", "user")).lower()

        if not role_name or not principal_name:
            continue

        role_id = f"azure_role:{role_name.lower().replace(' ', '_')}@{tenant}"
        if role_id not in seen_roles:
            graph.add_node(Node(
                id=role_id,
                name=role_name,
                node_type=NodeType.AZURE_ROLE,
                domain=tenant,
                is_high_value=role_name.lower() in _HIGH_VALUE_ROLES,
            ))
            seen_roles.add(role_id)

        if principal_type in ("user", "member"):
            p_type = NodeType.USER
            p_id = f"user:{principal_name.lower()}@{tenant}"
        elif principal_type in ("group",):
            p_type = NodeType.GROUP
            p_id = f"group:{principal_name.lower()}@{tenant}"
        elif principal_type in ("serviceprincipal", "service_principal"):
            p_type = NodeType.AZURE_SP
            p_id = f"sp:{principal_name.lower()}@{tenant}"
        else:
            p_type = NodeType.USER
            p_id = f"user:{principal_name.lower()}@{tenant}"

        if p_id not in seen_principals:
            graph.add_node(Node(
                id=p_id,
                name=principal_name,
                node_type=p_type,
                domain=tenant,
            ))
            seen_principals.add(p_id)

        graph.add_edge(Edge(
            source_id=p_id,
            target_id=role_id,
            edge_type=EdgeType.AZURE_ROLE_ASSIGNMENT,
            properties={
                "scope": rec.get("scope", rec.get("assignmentScope", "")),
                "assignment_type": rec.get("assignmentType", "direct"),
            },
        ))

    return graph


def parse_azure_apps(data: Union[str, Path, list[dict]], tenant: str = "contoso.test") -> IdentityGraph:
    """Parse Azure app registration data for app permission abuse paths."""
    records = _load_json(data)
    graph = IdentityGraph()

    for rec in records:
        app_name = rec.get("displayName", rec.get("app_name", ""))
        app_id = rec.get("appId", rec.get("app_id", ""))
        if not app_name:
            continue

        node_id = f"app:{app_id or app_name.lower()}@{tenant}"
        graph.add_node(Node(
            id=node_id,
            name=app_name,
            node_type=NodeType.AZURE_APP,
            domain=tenant,
            properties={
                "app_id": app_id,
                "permissions": rec.get("permissions", []),
                "credential_count": len(rec.get("credentials", [])),
            },
        ))

        owners = rec.get("owners", [])
        for owner in owners:
            owner_id = f"user:{owner.lower()}@{tenant}"
            if not graph.get_node(owner_id):
                graph.add_node(Node(
                    id=owner_id,
                    name=owner,
                    node_type=NodeType.USER,
                    domain=tenant,
                ))
            graph.add_edge(Edge(
                source_id=owner_id,
                target_id=node_id,
                edge_type=EdgeType.OWNS,
            ))

    return graph


def _load_json(data: Union[str, Path, list[dict]]) -> list[dict]:
    if isinstance(data, list):
        return data
    if isinstance(data, Path):
        text = data.read_text(encoding="utf-8")
    else:
        text = data
        path = Path(data)
        if path.exists():
            text = path.read_text(encoding="utf-8")
    parsed = json.loads(text.strip())
    return parsed if isinstance(parsed, list) else [parsed]
