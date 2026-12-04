"""Analyze delegation configurations for attack paths."""

from __future__ import annotations

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import EdgeType, Finding, NodeType, Severity


def find_delegation_issues(graph: IdentityGraph) -> list[Finding]:
    """Identify unconstrained and risky constrained delegation configurations."""
    findings: list[Finding] = []
    findings.extend(_check_unconstrained_delegation(graph))
    findings.extend(_check_constrained_delegation_to_sensitive(graph))
    return findings


def _check_unconstrained_delegation(graph: IdentityGraph) -> list[Finding]:
    """Find accounts and computers with unconstrained delegation enabled."""
    findings: list[Finding] = []
    check_types = (NodeType.USER, NodeType.COMPUTER, NodeType.SERVICE_ACCOUNT)

    for node in graph.get_all_nodes():
        if node.node_type not in check_types:
            continue
        if not node.properties.get("unconstrained_delegation"):
            has_delegation_edge = False
            for edge in graph.get_outgoing(node.id):
                if edge.edge_type == EdgeType.ALLOWED_TO_DELEGATE:
                    if edge.properties.get("type") == "unconstrained":
                        has_delegation_edge = True
                        break
            if not has_delegation_edge:
                continue

        findings.append(Finding(
            title=f"Unconstrained delegation: {node.display_name}",
            description=(
                f"{node.node_type.value.replace('_', ' ').title()} "
                f"{node.display_name} has unconstrained delegation enabled. "
                f"Any user authenticating to this system will have their TGT "
                f"cached, allowing impersonation of any authenticating principal."
            ),
            severity=Severity.CRITICAL,
            affected_nodes=[node.id],
            technique_id="T1550.003",
            remediation=(
                "Disable unconstrained delegation. Use constrained delegation "
                "or resource-based constrained delegation (RBCD) instead. "
                "Add sensitive accounts to the Protected Users group."
            ),
        ))

    return findings


def _check_constrained_delegation_to_sensitive(graph: IdentityGraph) -> list[Finding]:
    """Find constrained delegation targeting sensitive services (LDAP, CIFS on DCs)."""
    findings: list[Finding] = []
    sensitive_spns = {"ldap/", "cifs/", "host/", "http/", "mssql/"}

    for node in graph.get_all_nodes():
        delegation_target = node.properties.get("delegation", "")
        if not delegation_target:
            continue

        targets = delegation_target if isinstance(delegation_target, list) else [delegation_target]
        sensitive_targets = []
        for t in targets:
            t_lower = t.lower()
            for spn_prefix in sensitive_spns:
                if t_lower.startswith(spn_prefix):
                    sensitive_targets.append(t)
                    break

        if sensitive_targets:
            findings.append(Finding(
                title=f"Constrained delegation to sensitive SPN: {node.display_name}",
                description=(
                    f"{node.display_name} has constrained delegation configured "
                    f"to sensitive services: {', '.join(sensitive_targets)}. "
                    f"Compromising this account may allow impersonation of any "
                    f"user to those services."
                ),
                severity=Severity.HIGH,
                affected_nodes=[node.id],
                technique_id="T1550.003",
                remediation=(
                    "Review delegation targets. Remove delegation to domain "
                    "controller services (LDAP, CIFS). Use RBCD where possible."
                ),
            ))

    return findings
