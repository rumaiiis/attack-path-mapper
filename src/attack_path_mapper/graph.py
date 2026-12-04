"""Identity graph construction and traversal."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Optional

from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


class IdentityGraph:
    """Directed graph of identity objects and their relationships."""

    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {}
        self._edges: list[Edge] = []
        self._adjacency: dict[str, list[Edge]] = defaultdict(list)
        self._reverse_adjacency: dict[str, list[Edge]] = defaultdict(list)

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    def add_node(self, node: Node) -> None:
        self._nodes[node.id] = node

    def get_node(self, node_id: str) -> Optional[Node]:
        return self._nodes.get(node_id)

    def add_edge(self, edge: Edge) -> None:
        self._edges.append(edge)
        self._adjacency[edge.source_id].append(edge)
        self._reverse_adjacency[edge.target_id].append(edge)

    def get_outgoing(self, node_id: str) -> list[Edge]:
        return self._adjacency.get(node_id, [])

    def get_incoming(self, node_id: str) -> list[Edge]:
        return self._reverse_adjacency.get(node_id, [])

    def get_neighbors(self, node_id: str) -> list[str]:
        return [e.target_id for e in self.get_outgoing(node_id)]

    def get_nodes_by_type(self, node_type: NodeType) -> list[Node]:
        return [n for n in self._nodes.values() if n.node_type == node_type]

    def get_high_value_targets(self) -> list[Node]:
        return [n for n in self._nodes.values() if n.is_high_value]

    def get_all_nodes(self) -> list[Node]:
        return list(self._nodes.values())

    def get_all_edges(self) -> list[Edge]:
        return list(self._edges)

    def remove_edge(self, source_id: str, target_id: str, edge_type: EdgeType) -> bool:
        """Remove a specific edge. Returns True if found and removed."""
        for i, edge in enumerate(self._edges):
            if edge.source_id == source_id and edge.target_id == target_id and edge.edge_type == edge_type:
                self._edges.pop(i)
                self._adjacency[source_id] = [
                    e for e in self._adjacency[source_id]
                    if not (e.target_id == target_id and e.edge_type == edge_type)
                ]
                self._reverse_adjacency[target_id] = [
                    e for e in self._reverse_adjacency[target_id]
                    if not (e.source_id == source_id and e.edge_type == edge_type)
                ]
                return True
        return False

    def has_edge(self, source_id: str, target_id: str, edge_type: Optional[EdgeType] = None) -> bool:
        for edge in self._adjacency.get(source_id, []):
            if edge.target_id == target_id:
                if edge_type is None or edge.edge_type == edge_type:
                    return True
        return False

    def subgraph(self, node_ids: set[str]) -> "IdentityGraph":
        """Extract a subgraph containing only the specified nodes."""
        sub = IdentityGraph()
        for nid in node_ids:
            node = self.get_node(nid)
            if node:
                sub.add_node(node)
        for edge in self._edges:
            if edge.source_id in node_ids and edge.target_id in node_ids:
                sub.add_edge(edge)
        return sub

    def mark_high_value_targets(self, names: Optional[list[str]] = None) -> int:
        """Mark well-known high-value groups and roles. Returns count marked."""
        default_hvt = {
            "domain admins", "enterprise admins", "schema admins",
            "administrators", "account operators", "backup operators",
            "global administrator", "privileged role administrator",
            "exchange organization administrators",
        }
        targets = {n.lower() for n in names} if names else default_hvt
        count = 0
        for node in self._nodes.values():
            if node.name.lower() in targets:
                node.is_high_value = True
                count += 1
        return count

    def stats(self) -> dict[str, Any]:
        """Return summary statistics about the graph."""
        type_counts: dict[str, int] = defaultdict(int)
        for node in self._nodes.values():
            type_counts[node.node_type.value] += 1

        edge_type_counts: dict[str, int] = defaultdict(int)
        for edge in self._edges:
            edge_type_counts[edge.edge_type.value] += 1

        return {
            "total_nodes": self.node_count,
            "total_edges": self.edge_count,
            "node_types": dict(type_counts),
            "edge_types": dict(edge_type_counts),
            "high_value_targets": len(self.get_high_value_targets()),
        }
