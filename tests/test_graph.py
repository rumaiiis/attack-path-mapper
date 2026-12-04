"""Tests for identity graph construction and traversal."""

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


class TestIdentityGraph:
    def test_add_and_get_node(self):
        g = IdentityGraph()
        node = Node(id="user:test@corp.test", name="test", node_type=NodeType.USER, domain="corp.test")
        g.add_node(node)
        assert g.get_node("user:test@corp.test") is node
        assert g.node_count == 1

    def test_add_edge(self):
        g = IdentityGraph()
        g.add_node(Node(id="a", name="a", node_type=NodeType.USER))
        g.add_node(Node(id="b", name="b", node_type=NodeType.GROUP))
        g.add_edge(Edge(source_id="a", target_id="b", edge_type=EdgeType.MEMBER_OF))
        assert g.edge_count == 1
        assert g.has_edge("a", "b")
        assert not g.has_edge("b", "a")

    def test_has_edge_with_type(self):
        g = IdentityGraph()
        g.add_node(Node(id="a", name="a", node_type=NodeType.USER))
        g.add_node(Node(id="b", name="b", node_type=NodeType.GROUP))
        g.add_edge(Edge(source_id="a", target_id="b", edge_type=EdgeType.MEMBER_OF))
        assert g.has_edge("a", "b", EdgeType.MEMBER_OF)
        assert not g.has_edge("a", "b", EdgeType.ADMIN_TO)

    def test_get_neighbors(self):
        g = IdentityGraph()
        g.add_node(Node(id="a", name="a", node_type=NodeType.USER))
        g.add_node(Node(id="b", name="b", node_type=NodeType.GROUP))
        g.add_node(Node(id="c", name="c", node_type=NodeType.GROUP))
        g.add_edge(Edge(source_id="a", target_id="b", edge_type=EdgeType.MEMBER_OF))
        g.add_edge(Edge(source_id="a", target_id="c", edge_type=EdgeType.MEMBER_OF))
        assert set(g.get_neighbors("a")) == {"b", "c"}

    def test_get_nodes_by_type(self):
        g = IdentityGraph()
        g.add_node(Node(id="u1", name="u1", node_type=NodeType.USER))
        g.add_node(Node(id="u2", name="u2", node_type=NodeType.USER))
        g.add_node(Node(id="g1", name="g1", node_type=NodeType.GROUP))
        assert len(g.get_nodes_by_type(NodeType.USER)) == 2
        assert len(g.get_nodes_by_type(NodeType.GROUP)) == 1

    def test_high_value_targets(self):
        g = IdentityGraph()
        g.add_node(Node(id="da", name="Domain Admins", node_type=NodeType.GROUP, is_high_value=True))
        g.add_node(Node(id="users", name="Users", node_type=NodeType.GROUP))
        assert len(g.get_high_value_targets()) == 1

    def test_mark_high_value_targets(self):
        g = IdentityGraph()
        g.add_node(Node(id="da", name="Domain Admins", node_type=NodeType.GROUP))
        g.add_node(Node(id="ea", name="Enterprise Admins", node_type=NodeType.GROUP))
        g.add_node(Node(id="users", name="Domain Users", node_type=NodeType.GROUP))
        count = g.mark_high_value_targets()
        assert count == 2

    def test_subgraph(self, simple_graph):
        sub = simple_graph.subgraph({"user:jsmith@corp.test", "group:it_staff@corp.test"})
        assert sub.node_count == 2
        assert sub.edge_count == 1

    def test_stats(self, simple_graph):
        stats = simple_graph.stats()
        assert stats["total_nodes"] == 4
        assert stats["total_edges"] == 3
        assert stats["high_value_targets"] == 1

    def test_incoming_edges(self, simple_graph):
        incoming = simple_graph.get_incoming("group:domain_admins@corp.test")
        assert len(incoming) == 1
        assert incoming[0].source_id == "group:server_ops@corp.test"
