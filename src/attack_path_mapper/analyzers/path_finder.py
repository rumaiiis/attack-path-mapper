"""BFS/DFS attack path discovery from source to high-value targets."""

from __future__ import annotations

from collections import deque
from typing import Optional

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import AttackPath, Edge, EdgeType

_EDGE_WEIGHTS = {
    EdgeType.MEMBER_OF: 1.0,
    EdgeType.ADMIN_TO: 2.0,
    EdgeType.HAS_SESSION: 1.5,
    EdgeType.CAN_RDPINTO: 2.0,
    EdgeType.CAN_PSREMOTE: 2.0,
    EdgeType.GENERIC_ALL: 3.0,
    EdgeType.GENERIC_WRITE: 2.5,
    EdgeType.WRITE_DACL: 3.0,
    EdgeType.WRITE_OWNER: 3.0,
    EdgeType.FORCE_CHANGE_PASSWORD: 2.5,
    EdgeType.ADD_MEMBER: 2.0,
    EdgeType.ALLOWED_TO_DELEGATE: 3.0,
    EdgeType.HAS_SPN: 2.0,
    EdgeType.AZURE_ROLE_ASSIGNMENT: 1.5,
    EdgeType.AZURE_APP_ADMIN: 2.0,
    EdgeType.AWS_ASSUME_ROLE: 2.0,
    EdgeType.AWS_POLICY_ATTACHED: 1.0,
    EdgeType.OWNS: 2.0,
}


def find_shortest_path(
    graph: IdentityGraph,
    source_id: str,
    target_id: str,
) -> Optional[AttackPath]:
    """BFS shortest path from source to target node."""
    if source_id == target_id:
        return None
    if not graph.get_node(source_id) or not graph.get_node(target_id):
        return None

    visited: set[str] = {source_id}
    queue: deque[tuple[str, list[str], list[Edge]]] = deque()
    queue.append((source_id, [source_id], []))

    while queue:
        current, path_nodes, path_edges = queue.popleft()
        for edge in graph.get_outgoing(current):
            neighbor = edge.target_id
            if neighbor in visited:
                continue
            new_nodes = path_nodes + [neighbor]
            new_edges = path_edges + [edge]
            if neighbor == target_id:
                risk = _calculate_risk(new_edges)
                return AttackPath(
                    nodes=new_nodes,
                    edges=new_edges,
                    source_node=source_id,
                    target_node=target_id,
                    risk_score=risk,
                    description=_describe_path(graph, new_nodes, new_edges),
                )
            visited.add(neighbor)
            queue.append((neighbor, new_nodes, new_edges))

    return None


def find_all_paths(
    graph: IdentityGraph,
    source_id: str,
    target_id: str,
    max_depth: int = 8,
) -> list[AttackPath]:
    """DFS to find all paths up to max_depth from source to target."""
    if not graph.get_node(source_id) or not graph.get_node(target_id):
        return []

    results: list[AttackPath] = []
    stack: list[tuple[str, list[str], list[Edge], set[str]]] = [
        (source_id, [source_id], [], {source_id})
    ]

    while stack:
        current, path_nodes, path_edges, visited = stack.pop()
        if len(path_edges) >= max_depth:
            continue
        for edge in graph.get_outgoing(current):
            neighbor = edge.target_id
            if neighbor in visited:
                continue
            new_nodes = path_nodes + [neighbor]
            new_edges = path_edges + [edge]
            if neighbor == target_id:
                risk = _calculate_risk(new_edges)
                results.append(AttackPath(
                    nodes=new_nodes,
                    edges=new_edges,
                    source_node=source_id,
                    target_node=target_id,
                    risk_score=risk,
                    description=_describe_path(graph, new_nodes, new_edges),
                ))
            else:
                new_visited = visited | {neighbor}
                stack.append((neighbor, new_nodes, new_edges, new_visited))

    results.sort(key=lambda p: p.risk_score, reverse=True)
    return results


def find_paths_to_hvt(
    graph: IdentityGraph,
    source_id: str,
    max_depth: int = 6,
) -> list[AttackPath]:
    """Find paths from source to any high-value target."""
    targets = graph.get_high_value_targets()
    all_paths: list[AttackPath] = []
    for target in targets:
        path = find_shortest_path(graph, source_id, target.id)
        if path:
            all_paths.append(path)
    all_paths.sort(key=lambda p: (p.length, -p.risk_score))
    return all_paths


def _calculate_risk(edges: list[Edge]) -> float:
    """Risk score based on edge types along the path. Higher = more dangerous."""
    if not edges:
        return 0.0
    total = sum(_EDGE_WEIGHTS.get(e.edge_type, 1.0) for e in edges)
    length_penalty = max(1.0, len(edges) * 0.8)
    return round(total / length_penalty, 2)


def _describe_path(graph: IdentityGraph, nodes: list[str], edges: list[Edge]) -> str:
    """Generate human-readable description of an attack path."""
    parts = []
    for i, edge in enumerate(edges):
        src = graph.get_node(nodes[i])
        tgt = graph.get_node(nodes[i + 1])
        src_name = src.display_name if src else nodes[i]
        tgt_name = tgt.display_name if tgt else nodes[i + 1]
        parts.append(f"{src_name} --[{edge.edge_type.value}]--> {tgt_name}")
    return " | ".join(parts)
