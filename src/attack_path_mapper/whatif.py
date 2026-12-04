"""What-if analysis: simulate the impact of removing a vulnerability or edge."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from attack_path_mapper.analyzers.path_finder import find_paths_to_hvt, find_all_paths
from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import AttackPath, Edge, EdgeType, Node


@dataclass
class WhatIfResult:
    """Result of a what-if simulation."""
    removed_edge_type: Optional[str] = None
    removed_node_id: Optional[str] = None
    paths_before: int = 0
    paths_after: int = 0
    paths_eliminated: int = 0
    reduction_pct: float = 0.0
    affected_sources: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class ReductionRecommendation:
    """A recommended change to reduce attack surface."""
    priority: int  # 1=highest
    action: str
    target: str
    impact: str
    paths_eliminated: int
    technique_ids: list[str] = field(default_factory=list)


def simulate_remove_edge_type(
    graph: IdentityGraph,
    edge_type: EdgeType,
    source_ids: Optional[list[str]] = None,
) -> WhatIfResult:
    """Simulate removing all edges of a given type and measure path reduction."""
    if source_ids is None:
        source_ids = [n.id for n in graph.get_all_nodes() if not n.is_high_value][:20]

    paths_before = 0
    paths_after = 0

    for sid in source_ids:
        before = find_paths_to_hvt(graph, sid, max_depth=5)
        paths_before += len(before)

    removed_edges = []
    for edge in graph.get_all_edges():
        if edge.edge_type == edge_type:
            removed_edges.append(edge)

    for edge in removed_edges:
        graph.remove_edge(edge.source_id, edge.target_id, edge.edge_type)

    for sid in source_ids:
        after = find_paths_to_hvt(graph, sid, max_depth=5)
        paths_after += len(after)

    for edge in removed_edges:
        graph.add_edge(edge)

    eliminated = paths_before - paths_after
    reduction = (eliminated / paths_before * 100) if paths_before > 0 else 0

    return WhatIfResult(
        removed_edge_type=edge_type.value,
        paths_before=paths_before,
        paths_after=paths_after,
        paths_eliminated=eliminated,
        reduction_pct=round(reduction, 1),
        affected_sources=source_ids[:5],
        description=f"Removing all {edge_type.value} edges eliminates {eliminated} paths ({reduction:.1f}% reduction)",
    )


def simulate_remove_node(
    graph: IdentityGraph,
    node_id: str,
    source_ids: Optional[list[str]] = None,
) -> WhatIfResult:
    """Simulate removing a node (e.g., disabling an account) and measure impact."""
    node = graph.get_node(node_id)
    if not node:
        return WhatIfResult(
            removed_node_id=node_id,
            description=f"Node {node_id} not found",
        )

    if source_ids is None:
        source_ids = [n.id for n in graph.get_all_nodes() if not n.is_high_value and n.id != node_id][:20]

    paths_before = 0
    for sid in source_ids:
        before = find_paths_to_hvt(graph, sid, max_depth=5)
        paths_before += len(before)

    incoming = list(graph.get_incoming(node_id))
    outgoing = list(graph.get_outgoing(node_id))
    all_edges = incoming + outgoing

    for edge in all_edges:
        graph.remove_edge(edge.source_id, edge.target_id, edge.edge_type)

    paths_after = 0
    for sid in source_ids:
        if sid == node_id:
            continue
        after = find_paths_to_hvt(graph, sid, max_depth=5)
        paths_after += len(after)

    for edge in all_edges:
        graph.add_edge(edge)

    eliminated = paths_before - paths_after
    reduction = (eliminated / paths_before * 100) if paths_before > 0 else 0

    return WhatIfResult(
        removed_node_id=node_id,
        paths_before=paths_before,
        paths_after=paths_after,
        paths_eliminated=eliminated,
        reduction_pct=round(reduction, 1),
        description=f"Removing {node.display_name} eliminates {eliminated} paths ({reduction:.1f}% reduction)",
    )


def generate_reduction_recommendations(
    graph: IdentityGraph,
    max_recommendations: int = 10,
) -> list[ReductionRecommendation]:
    """Analyze the graph and generate prioritized attack surface reduction recommendations."""
    recs: list[ReductionRecommendation] = []
    priority = 1

    dangerous_edges = [
        EdgeType.GENERIC_ALL,
        EdgeType.WRITE_DACL,
        EdgeType.WRITE_OWNER,
        EdgeType.FORCE_CHANGE_PASSWORD,
    ]
    for etype in dangerous_edges:
        edges = [e for e in graph.get_all_edges() if e.edge_type == etype]
        if edges:
            recs.append(ReductionRecommendation(
                priority=priority,
                action=f"Remove or restrict {etype.value} permissions",
                target=f"{len(edges)} edges of type {etype.value}",
                impact=f"Eliminates {etype.value}-based privilege escalation paths",
                paths_eliminated=len(edges),
                technique_ids=["T1078", "T1098"],
            ))
            priority += 1

    kerberoastable = [
        n for n in graph.get_all_nodes()
        if any(e.edge_type == EdgeType.HAS_SPN for e in graph.get_outgoing(n.id))
    ]
    if kerberoastable:
        recs.append(ReductionRecommendation(
            priority=priority,
            action="Remove unnecessary SPNs or use managed service accounts",
            target=f"{len(kerberoastable)} accounts with SPNs",
            impact="Prevents Kerberoasting attacks on service accounts",
            paths_eliminated=len(kerberoastable),
            technique_ids=["T1558.003"],
        ))
        priority += 1

    delegated = [
        e for e in graph.get_all_edges()
        if e.edge_type == EdgeType.ALLOWED_TO_DELEGATE
    ]
    if delegated:
        recs.append(ReductionRecommendation(
            priority=priority,
            action="Restrict or remove unconstrained delegation",
            target=f"{len(delegated)} delegation relationships",
            impact="Prevents token impersonation through delegation abuse",
            paths_eliminated=len(delegated),
            technique_ids=["T1134.001"],
        ))
        priority += 1

    admin_edges = [e for e in graph.get_all_edges() if e.edge_type == EdgeType.ADMIN_TO]
    if len(admin_edges) > 5:
        recs.append(ReductionRecommendation(
            priority=priority,
            action="Reduce local admin rights using LAPS or tiered admin model",
            target=f"{len(admin_edges)} AdminTo relationships",
            impact="Limits lateral movement through local admin credential reuse",
            paths_eliminated=len(admin_edges),
            technique_ids=["T1078.003", "T1021.002"],
        ))
        priority += 1

    recs = recs[:max_recommendations]
    return recs


def format_recommendations(recs: list[ReductionRecommendation]) -> str:
    """Format recommendations as terminal output."""
    if not recs:
        return "No recommendations generated."

    lines = ["Attack Surface Reduction Recommendations", "=" * 50]
    for rec in recs:
        mitre = ", ".join(rec.technique_ids) if rec.technique_ids else "n/a"
        lines.extend([
            "",
            f"  [{rec.priority}] {rec.action}",
            f"      Target: {rec.target}",
            f"      Impact: {rec.impact}",
            f"      MITRE: {mitre}",
        ])
    return "\n".join(lines)
