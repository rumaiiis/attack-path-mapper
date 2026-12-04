"""Parse AWS IAM policy and role data."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Union

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


_DANGEROUS_ACTIONS = {
    "iam:CreateUser", "iam:CreateRole", "iam:AttachRolePolicy",
    "iam:AttachUserPolicy", "iam:PutRolePolicy", "iam:PutUserPolicy",
    "iam:PassRole", "sts:AssumeRole", "iam:CreateAccessKey",
    "iam:UpdateLoginProfile", "lambda:CreateFunction",
    "lambda:InvokeFunction", "ec2:RunInstances",
    "s3:*", "iam:*",
}


def parse_aws_iam(data: Union[str, Path, list[dict]], account: str = "123456789012") -> IdentityGraph:
    """Parse AWS IAM user/role/policy data into an identity graph."""
    records = _load_json(data)
    graph = IdentityGraph()

    for rec in records:
        rec_type = rec.get("type", "user").lower()
        name = rec.get("name", rec.get("UserName", rec.get("RoleName", "")))
        arn = rec.get("arn", rec.get("Arn", ""))
        if not name:
            continue

        if rec_type == "role":
            node_id = f"aws_role:{name.lower()}@{account}"
            node = Node(
                id=node_id,
                name=name,
                node_type=NodeType.AWS_ROLE,
                domain=account,
                properties={"arn": arn},
            )
            if name.lower() in ("admin", "administrator", "organizationaccountaccessrole"):
                node.is_high_value = True
            graph.add_node(node)

            trust_policy = rec.get("trust_policy", rec.get("AssumeRolePolicyDocument", {}))
            for principal in _extract_trust_principals(trust_policy):
                p_id = f"user:{principal.lower()}@{account}"
                if not graph.get_node(p_id):
                    graph.add_node(Node(
                        id=p_id, name=principal, node_type=NodeType.USER, domain=account,
                    ))
                graph.add_edge(Edge(
                    source_id=p_id,
                    target_id=node_id,
                    edge_type=EdgeType.AWS_ASSUME_ROLE,
                ))
        else:
            node_id = f"user:{name.lower()}@{account}"
            graph.add_node(Node(
                id=node_id,
                name=name,
                node_type=NodeType.USER,
                domain=account,
                properties={
                    "arn": arn,
                    "access_keys": len(rec.get("access_keys", [])),
                    "mfa_enabled": rec.get("mfa_enabled", False),
                },
            ))

        policies = rec.get("policies", rec.get("AttachedPolicies", []))
        for pol in policies:
            pol_name = pol if isinstance(pol, str) else pol.get("PolicyName", pol.get("name", ""))
            if not pol_name:
                continue
            pol_id = f"aws_policy:{pol_name.lower()}@{account}"
            if not graph.get_node(pol_id):
                actions = _extract_policy_actions(pol) if isinstance(pol, dict) else []
                is_dangerous = bool(set(actions) & _DANGEROUS_ACTIONS)
                graph.add_node(Node(
                    id=pol_id,
                    name=pol_name,
                    node_type=NodeType.AWS_POLICY,
                    domain=account,
                    is_high_value=pol_name.lower() == "administratoraccess",
                    properties={"actions": actions, "dangerous": is_dangerous},
                ))
            graph.add_edge(Edge(
                source_id=node_id,
                target_id=pol_id,
                edge_type=EdgeType.AWS_POLICY_ATTACHED,
            ))

    return graph


def _extract_trust_principals(trust_policy: dict) -> list[str]:
    principals = []
    for statement in trust_policy.get("Statement", []):
        principal = statement.get("Principal", {})
        if isinstance(principal, str):
            principals.append(principal.split("/")[-1])
        elif isinstance(principal, dict):
            for key in ("AWS", "Service"):
                vals = principal.get(key, [])
                if isinstance(vals, str):
                    vals = [vals]
                for v in vals:
                    principals.append(v.split("/")[-1])
    return principals


def _extract_policy_actions(pol: dict) -> list[str]:
    actions = []
    for statement in pol.get("policy_document", {}).get("Statement", []):
        act = statement.get("Action", [])
        if isinstance(act, str):
            actions.append(act)
        elif isinstance(act, list):
            actions.extend(act)
    return actions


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
