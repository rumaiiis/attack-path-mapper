"""Identify Kerberoastable accounts in the identity graph."""

from __future__ import annotations

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import EdgeType, Finding, NodeType, Severity


def find_kerberoastable(graph: IdentityGraph) -> list[Finding]:
    """Find user accounts with SPNs set (Kerberoastable)."""
    findings: list[Finding] = []

    for node in graph.get_nodes_by_type(NodeType.USER):
        spn = node.properties.get("spn", "")
        if not spn:
            for edge in graph.get_outgoing(node.id):
                if edge.edge_type == EdgeType.HAS_SPN:
                    spn = edge.properties.get("spn", "set")
                    break

        if not spn:
            continue
        if not node.enabled:
            continue

        is_admin = False
        for edge in graph.get_outgoing(node.id):
            if edge.edge_type == EdgeType.MEMBER_OF:
                target = graph.get_node(edge.target_id)
                if target and target.is_high_value:
                    is_admin = True
                    break

        severity = Severity.CRITICAL if is_admin else Severity.HIGH
        admin_note = " (member of admin group)" if is_admin else ""

        findings.append(Finding(
            title=f"Kerberoastable: {node.display_name}{admin_note}",
            description=(
                f"User {node.display_name} has SPN '{spn}' set and is "
                f"vulnerable to Kerberoasting. An attacker with any valid "
                f"domain credential can request and offline-crack this "
                f"account's service ticket."
            ),
            severity=severity,
            affected_nodes=[node.id],
            technique_id="T1558.003",
            remediation=(
                "Remove the SPN if the service is no longer needed. "
                "If the SPN is required, use a Group Managed Service Account (gMSA) "
                "or set a strong (25+ character) password."
            ),
        ))

    return findings
