"""Tests for privilege escalation pattern detection."""

from attack_path_mapper.analyzers.priv_esc import find_priv_esc_patterns
from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType, Severity


class TestPrivEscPatterns:
    def test_nested_group_chain(self, simple_graph):
        findings = find_priv_esc_patterns(simple_graph)
        chain_findings = [f for f in findings if "Nested group chain" in f.title]
        assert len(chain_findings) >= 1
        assert chain_findings[0].severity == Severity.HIGH

    def test_dangerous_acl(self):
        g = IdentityGraph()
        g.add_node(Node(id="u1", name="attacker", node_type=NodeType.USER, domain="corp.test"))
        g.add_node(Node(id="da", name="Domain Admins", node_type=NodeType.GROUP, domain="corp.test", is_high_value=True))
        g.add_edge(Edge(source_id="u1", target_id="da", edge_type=EdgeType.GENERIC_ALL))
        findings = find_priv_esc_patterns(g)
        acl_findings = [f for f in findings if "GenericAll" in f.title]
        assert len(acl_findings) == 1
        assert acl_findings[0].severity == Severity.CRITICAL

    def test_write_dacl_on_hvt(self):
        g = IdentityGraph()
        g.add_node(Node(id="u1", name="user1", node_type=NodeType.USER, domain="corp.test"))
        g.add_node(Node(id="da", name="Domain Admins", node_type=NodeType.GROUP, domain="corp.test", is_high_value=True))
        g.add_edge(Edge(source_id="u1", target_id="da", edge_type=EdgeType.WRITE_DACL))
        findings = find_priv_esc_patterns(g)
        dacl_findings = [f for f in findings if "WriteDacl" in f.title]
        assert len(dacl_findings) == 1

    def test_excessive_admin_members(self):
        g = IdentityGraph()
        g.add_node(Node(id="da", name="Domain Admins", node_type=NodeType.GROUP, domain="corp.test", is_high_value=True))
        for i in range(8):
            uid = f"user:u{i}@corp.test"
            g.add_node(Node(id=uid, name=f"u{i}", node_type=NodeType.USER, domain="corp.test"))
            g.add_edge(Edge(source_id=uid, target_id="da", edge_type=EdgeType.MEMBER_OF))
        findings = find_priv_esc_patterns(g)
        excessive = [f for f in findings if "Excessive members" in f.title]
        assert len(excessive) == 1
        assert excessive[0].severity == Severity.MEDIUM

    def test_no_findings_clean_graph(self):
        g = IdentityGraph()
        g.add_node(Node(id="u1", name="user1", node_type=NodeType.USER))
        g.add_node(Node(id="g1", name="Users", node_type=NodeType.GROUP))
        g.add_edge(Edge(source_id="u1", target_id="g1", edge_type=EdgeType.MEMBER_OF))
        findings = find_priv_esc_patterns(g)
        assert len(findings) == 0
