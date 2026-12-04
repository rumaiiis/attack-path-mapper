"""Tests for attack path discovery."""

from attack_path_mapper.analyzers.path_finder import (
    find_all_paths,
    find_paths_to_hvt,
    find_shortest_path,
)
from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


class TestFindShortestPath:
    def test_direct_path(self, simple_graph):
        path = find_shortest_path(
            simple_graph,
            "user:jsmith@corp.test",
            "group:it_staff@corp.test",
        )
        assert path is not None
        assert path.length == 1
        assert path.source_node == "user:jsmith@corp.test"

    def test_multi_hop_path(self, simple_graph):
        path = find_shortest_path(
            simple_graph,
            "user:jsmith@corp.test",
            "group:domain_admins@corp.test",
        )
        assert path is not None
        assert path.length == 3
        assert path.risk_score > 0

    def test_no_path(self):
        g = IdentityGraph()
        g.add_node(Node(id="a", name="a", node_type=NodeType.USER))
        g.add_node(Node(id="b", name="b", node_type=NodeType.GROUP))
        path = find_shortest_path(g, "a", "b")
        assert path is None

    def test_same_node(self, simple_graph):
        path = find_shortest_path(simple_graph, "user:jsmith@corp.test", "user:jsmith@corp.test")
        assert path is None

    def test_nonexistent_node(self, simple_graph):
        path = find_shortest_path(simple_graph, "user:nobody@corp.test", "group:domain_admins@corp.test")
        assert path is None


class TestFindAllPaths:
    def test_finds_paths(self, simple_graph):
        paths = find_all_paths(
            simple_graph,
            "user:jsmith@corp.test",
            "group:domain_admins@corp.test",
        )
        assert len(paths) >= 1

    def test_max_depth(self, simple_graph):
        paths = find_all_paths(
            simple_graph,
            "user:jsmith@corp.test",
            "group:domain_admins@corp.test",
            max_depth=2,
        )
        assert len(paths) == 0

    def test_sorted_by_risk(self):
        g = IdentityGraph()
        g.add_node(Node(id="a", name="a", node_type=NodeType.USER))
        g.add_node(Node(id="b", name="b", node_type=NodeType.GROUP))
        g.add_node(Node(id="c", name="c", node_type=NodeType.GROUP))
        g.add_edge(Edge(source_id="a", target_id="b", edge_type=EdgeType.MEMBER_OF))
        g.add_edge(Edge(source_id="a", target_id="c", edge_type=EdgeType.GENERIC_ALL))
        g.add_edge(Edge(source_id="b", target_id="c", edge_type=EdgeType.MEMBER_OF))
        paths = find_all_paths(g, "a", "c")
        assert len(paths) == 2
        assert paths[0].risk_score >= paths[1].risk_score


class TestFindPathsToHVT:
    def test_finds_hvt_paths(self, simple_graph):
        paths = find_paths_to_hvt(simple_graph, "user:jsmith@corp.test")
        assert len(paths) >= 1
        assert all(p.target_node == "group:domain_admins@corp.test" for p in paths)

    def test_no_hvt_reachable(self):
        g = IdentityGraph()
        g.add_node(Node(id="a", name="a", node_type=NodeType.USER))
        g.add_node(Node(id="b", name="b", node_type=NodeType.GROUP, is_high_value=True))
        paths = find_paths_to_hvt(g, "a")
        assert len(paths) == 0
