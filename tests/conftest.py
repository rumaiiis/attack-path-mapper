"""Shared fixtures for attack-path-mapper tests."""

from __future__ import annotations

import pytest

from attack_path_mapper.graph import IdentityGraph
from attack_path_mapper.models import Edge, EdgeType, Node, NodeType


@pytest.fixture
def simple_graph() -> IdentityGraph:
    """Small AD graph: user -> group -> Domain Admins."""
    g = IdentityGraph()

    g.add_node(Node(id="user:jsmith@corp.test", name="jsmith", node_type=NodeType.USER, domain="corp.test"))
    g.add_node(Node(id="group:it_staff@corp.test", name="IT Staff", node_type=NodeType.GROUP, domain="corp.test"))
    g.add_node(Node(id="group:server_ops@corp.test", name="Server Operators", node_type=NodeType.GROUP, domain="corp.test"))
    g.add_node(Node(id="group:domain_admins@corp.test", name="Domain Admins", node_type=NodeType.GROUP, domain="corp.test", is_high_value=True))

    g.add_edge(Edge(source_id="user:jsmith@corp.test", target_id="group:it_staff@corp.test", edge_type=EdgeType.MEMBER_OF))
    g.add_edge(Edge(source_id="group:it_staff@corp.test", target_id="group:server_ops@corp.test", edge_type=EdgeType.MEMBER_OF))
    g.add_edge(Edge(source_id="group:server_ops@corp.test", target_id="group:domain_admins@corp.test", edge_type=EdgeType.MEMBER_OF))

    return g


@pytest.fixture
def kerberoast_graph() -> IdentityGraph:
    """Graph with Kerberoastable service accounts."""
    g = IdentityGraph()

    svc = Node(id="user:svc_sql@corp.test", name="svc_sql", node_type=NodeType.USER, domain="corp.test",
               properties={"spn": "MSSQLSvc/db01.corp.test:1433"})
    g.add_node(svc)
    g.add_node(Node(id="group:domain_admins@corp.test", name="Domain Admins", node_type=NodeType.GROUP, domain="corp.test", is_high_value=True))
    g.add_edge(Edge(source_id="user:svc_sql@corp.test", target_id="group:domain_admins@corp.test", edge_type=EdgeType.MEMBER_OF))
    g.add_edge(Edge(source_id="user:svc_sql@corp.test", target_id="user:svc_sql@corp.test", edge_type=EdgeType.HAS_SPN, properties={"spn": "MSSQLSvc/db01.corp.test:1433"}))

    return g
