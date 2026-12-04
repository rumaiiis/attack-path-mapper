"""Risk scoring engine for attack paths -- quantifies path severity and prioritizes remediation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from attack_path_mapper.models import (
    EdgeType,
    Finding,
    Node,
    NodeType,
    Severity,
)
from attack_path_mapper.graph import IdentityGraph


EDGE_RISK_WEIGHTS: dict[str, float] = {
    "GenericAll": 10.0,
    "WriteDacl": 9.0,
    "WriteOwner": 9.0,
    "GenericWrite": 8.0,
    "ForceChangePassword": 7.0,
    "AddMember": 6.0,
    "MemberOf": 2.0,
    "AdminTo": 8.0,
    "CanRDP": 4.0,
    "ExecuteDCOM": 5.0,
    "AllowedToDelegate": 7.0,
    "HasSPN": 5.0,
    "Owns": 6.0,
    "ReadLAPSPassword": 8.0,
    "Contains": 1.0,
    "GPLink": 3.0,
    "AllExtendedRights": 7.0,
    "AssumeRole": 7.0,
    "AttachPolicy": 6.0,
    "RoleAssignment": 5.0,
}

NODE_VALUE_WEIGHTS: dict[str, float] = {
    "domain_admin_group": 10.0,
    "enterprise_admin_group": 10.0,
    "domain_controller": 9.0,
    "high_value_target": 8.0,
    "service_account": 5.0,
    "user": 3.0,
    "computer": 3.0,
    "group": 2.0,
    "ou": 1.0,
}


@dataclass
class PathRiskScore:
    path_description: str
    total_score: float
    edge_scores: list[tuple[str, float]]
    target_value: float
    hop_penalty: float
    risk_tier: str
    remediation_priority: int


@dataclass
class NodeRiskProfile:
    node_id: str
    node_name: str
    inbound_risk: float
    outbound_risk: float
    paths_through: int
    risk_tier: str
    is_chokepoint: bool


@dataclass
class RiskReport:
    total_paths_scored: int
    critical_paths: int
    high_paths: int
    medium_paths: int
    low_paths: int
    path_scores: list[PathRiskScore]
    chokepoints: list[NodeRiskProfile]
    top_remediation: list[str]


def _risk_tier(score: float) -> str:
    if score >= 80:
        return "critical"
    elif score >= 60:
        return "high"
    elif score >= 40:
        return "medium"
    return "low"


def score_path(
    graph: IdentityGraph,
    node_ids: list[str],
    edge_types: list[str],
) -> PathRiskScore:
    edge_scores = []
    total_edge_risk = 0.0

    for etype in edge_types:
        weight = EDGE_RISK_WEIGHTS.get(etype, 3.0)
        edge_scores.append((etype, weight))
        total_edge_risk += weight

    target_node = graph.get_node(node_ids[-1]) if node_ids else None
    target_value = 3.0
    if target_node:
        if target_node.high_value:
            target_value = 10.0
        else:
            target_value = NODE_VALUE_WEIGHTS.get(target_node.node_type.value, 3.0)

    hop_count = max(len(node_ids) - 1, 1)
    hop_penalty = max(0, (hop_count - 3) * 2.0)

    raw = total_edge_risk + target_value * 2 - hop_penalty
    normalized = min(100.0, max(0.0, raw * (100.0 / 50.0)))

    tier = _risk_tier(normalized)

    priority_map = {"critical": 1, "high": 2, "medium": 3, "low": 4}
    priority = priority_map.get(tier, 4)

    source_name = ""
    target_name = ""
    if node_ids:
        src = graph.get_node(node_ids[0])
        tgt = graph.get_node(node_ids[-1])
        source_name = src.display_name if src else node_ids[0]
        target_name = tgt.display_name if tgt else node_ids[-1]

    return PathRiskScore(
        path_description=f"{source_name} -> {target_name} ({hop_count} hops)",
        total_score=round(normalized, 1),
        edge_scores=edge_scores,
        target_value=target_value,
        hop_penalty=hop_penalty,
        risk_tier=tier,
        remediation_priority=priority,
    )


def identify_chokepoints(
    graph: IdentityGraph,
    all_paths: list[list[str]],
) -> list[NodeRiskProfile]:
    node_counts: dict[str, int] = {}
    for path in all_paths:
        for nid in path[1:-1]:
            node_counts[nid] = node_counts.get(nid, 0) + 1

    profiles = []
    for nid, count in node_counts.items():
        node = graph.get_node(nid)
        if not node:
            continue

        in_edges = graph.get_edges_to(nid) if hasattr(graph, "get_edges_to") else []
        out_edges = graph.get_edges_from(nid) if hasattr(graph, "get_edges_from") else []

        in_risk = sum(EDGE_RISK_WEIGHTS.get(e.edge_type.value, 3.0) for e in in_edges)
        out_risk = sum(EDGE_RISK_WEIGHTS.get(e.edge_type.value, 3.0) for e in out_edges)

        is_chokepoint = count >= max(len(all_paths) * 0.3, 2)

        combined = (in_risk + out_risk) / 2 + count * 5
        tier = _risk_tier(min(combined, 100))

        profiles.append(NodeRiskProfile(
            node_id=nid,
            node_name=node.display_name,
            inbound_risk=in_risk,
            outbound_risk=out_risk,
            paths_through=count,
            risk_tier=tier,
            is_chokepoint=is_chokepoint,
        ))

    profiles.sort(key=lambda p: p.paths_through, reverse=True)
    return profiles


def print_risk_report(scores: list[PathRiskScore], chokepoints: list[NodeRiskProfile]) -> None:
    print("=" * 70)
    print("  ATTACK PATH RISK SCORING")
    print("=" * 70)

    crit = sum(1 for s in scores if s.risk_tier == "critical")
    high = sum(1 for s in scores if s.risk_tier == "high")
    med = sum(1 for s in scores if s.risk_tier == "medium")
    low = sum(1 for s in scores if s.risk_tier == "low")

    print(f"  Paths scored: {len(scores)}")
    print(f"  Risk breakdown: {crit} critical, {high} high, {med} medium, {low} low")

    if scores:
        print(f"\n  Top paths by risk:")
        for s in sorted(scores, key=lambda x: x.total_score, reverse=True)[:10]:
            print(f"    [{s.risk_tier.upper()}] {s.total_score:.0f} -- {s.path_description}")
            for edge, weight in s.edge_scores:
                print(f"      {edge}: {weight:.1f}")

    choke = [c for c in chokepoints if c.is_chokepoint]
    if choke:
        print(f"\n  Chokepoints (appear in 30%+ of paths):")
        for c in choke[:5]:
            print(f"    {c.node_name}: {c.paths_through} paths, risk tier={c.risk_tier}")

    print("=" * 70)
