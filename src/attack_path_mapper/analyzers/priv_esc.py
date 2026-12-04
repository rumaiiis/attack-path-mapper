"""Detect known privilege escalation patterns in identity graphs."""

from __future__ import annotations

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import EdgeType, Finding, NodeType, Severity


def find_priv_esc_patterns(graph: IdentityGraph) -> list[Finding]:
    """Scan graph for known privilege escalation patterns."""
    findings: list[Finding] = []
    findings.extend(_check_nested_group_chains(graph))
    findings.extend(_check_dangerous_acl_edges(graph))
    findings.extend(_check_overprivileged_service_accounts(graph))
    findings.extend(_check_direct_admin_membership(graph))
    return findings


def _check_nested_group_chains(graph: IdentityGraph) -> list[Finding]:
    """Detect users who reach high-value groups through nested group membership."""
    findings: list[Finding] = []
    hvt = graph.get_high_value_targets()
    hvt_ids = {n.id for n in hvt}

    for user in graph.get_nodes_by_type(NodeType.USER):
        visited: set[str] = set()
        stack = [user.id]
        chain_length = 0
        reached_hvt = []

        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            chain_length += 1
            for edge in graph.get_outgoing(current):
                if edge.edge_type == EdgeType.MEMBER_OF:
                    if edge.target_id in hvt_ids:
                        target = graph.get_node(edge.target_id)
                        reached_hvt.append(target.name if target else edge.target_id)
                    stack.append(edge.target_id)

        if reached_hvt and chain_length > 3:
            findings.append(Finding(
                title=f"Nested group chain to {', '.join(reached_hvt)}",
                description=(
                    f"User {user.display_name} reaches high-value group(s) "
                    f"through a chain of {chain_length - 1} nested groups"
                ),
                severity=Severity.HIGH,
                affected_nodes=[user.id],
                technique_id="T1069.002",
                remediation="Review and flatten nested group memberships. Remove unnecessary transitive access.",
            ))

    return findings


def _check_dangerous_acl_edges(graph: IdentityGraph) -> list[Finding]:
    """Detect dangerous ACL-based permissions (GenericAll, WriteDacl, etc.)."""
    dangerous_types = {
        EdgeType.GENERIC_ALL, EdgeType.GENERIC_WRITE,
        EdgeType.WRITE_DACL, EdgeType.WRITE_OWNER,
        EdgeType.FORCE_CHANGE_PASSWORD, EdgeType.ADD_MEMBER,
    }

    findings: list[Finding] = []
    for edge in graph.get_all_edges():
        if edge.edge_type not in dangerous_types:
            continue
        target_node = graph.get_node(edge.target_id)
        if not target_node or not target_node.is_high_value:
            continue
        source_node = graph.get_node(edge.source_id)
        src_name = source_node.display_name if source_node else edge.source_id
        tgt_name = target_node.display_name if target_node else edge.target_id
        findings.append(Finding(
            title=f"{edge.edge_type.value} on {tgt_name}",
            description=(
                f"{src_name} has {edge.edge_type.value} permission on high-value "
                f"target {tgt_name}"
            ),
            severity=Severity.CRITICAL,
            affected_nodes=[edge.source_id, edge.target_id],
            technique_id="T1222.001",
            remediation=f"Remove {edge.edge_type.value} permission from {src_name} on {tgt_name}.",
        ))

    return findings


def _check_overprivileged_service_accounts(graph: IdentityGraph) -> list[Finding]:
    """Detect service accounts with admin-level group memberships."""
    findings: list[Finding] = []
    for node in graph.get_nodes_by_type(NodeType.SERVICE_ACCOUNT):
        admin_groups = []
        for edge in graph.get_outgoing(node.id):
            if edge.edge_type == EdgeType.MEMBER_OF:
                target = graph.get_node(edge.target_id)
                if target and target.is_high_value:
                    admin_groups.append(target.name)

        if admin_groups:
            findings.append(Finding(
                title=f"Service account in admin group: {node.display_name}",
                description=(
                    f"Service account {node.display_name} is a member of high-value "
                    f"groups: {', '.join(admin_groups)}"
                ),
                severity=Severity.HIGH,
                affected_nodes=[node.id],
                technique_id="T1078.002",
                remediation="Apply least-privilege principle. Use managed service accounts with restricted permissions.",
            ))

    return findings


def _check_direct_admin_membership(graph: IdentityGraph) -> list[Finding]:
    """Flag users directly in admin groups (not necessarily a vuln but worth noting)."""
    findings: list[Finding] = []
    admin_groups = {n.id: n for n in graph.get_high_value_targets() if n.node_type == NodeType.GROUP}

    for group_id, group_node in admin_groups.items():
        members = []
        for edge in graph.get_incoming(group_id):
            if edge.edge_type == EdgeType.MEMBER_OF:
                src = graph.get_node(edge.source_id)
                if src and src.node_type == NodeType.USER:
                    members.append(src.display_name)

        if len(members) > 5:
            findings.append(Finding(
                title=f"Excessive members in {group_node.name}",
                description=(
                    f"{group_node.name} has {len(members)} direct user members. "
                    f"Consider reducing to minimize blast radius."
                ),
                severity=Severity.MEDIUM,
                affected_nodes=[group_id],
                technique_id="T1078",
                remediation="Review membership and remove accounts that do not require admin access.",
            ))

    return findings
