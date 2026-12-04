"""Tests for AD, Azure, and AWS parsers."""

import json
from pathlib import Path

import pytest

from attack_path_mapper.models import EdgeType, NodeType
from attack_path_mapper.parsers.ad_parser import (
    build_ad_graph,
    parse_ad_groups,
    parse_ad_users,
)
from attack_path_mapper.parsers.aws_parser import parse_aws_iam
from attack_path_mapper.parsers.azure_parser import parse_azure_roles


class TestADUserParser:
    def test_parse_users_from_list(self):
        users_data = [
            {"sAMAccountName": "jsmith", "Enabled": True, "servicePrincipalName": ""},
            {"sAMAccountName": "agarcia", "Enabled": True, "adminCount": 1},
        ]
        nodes = parse_ad_users(users_data, domain="lab.test")
        assert len(nodes) == 2
        assert nodes[0].name == "jsmith"
        assert nodes[0].domain == "lab.test"
        assert nodes[0].node_type == NodeType.USER

    def test_parse_users_from_json_string(self):
        data = json.dumps([{"sAMAccountName": "testuser", "Enabled": True}])
        nodes = parse_ad_users(data)
        assert len(nodes) == 1

    def test_disabled_user(self):
        nodes = parse_ad_users([{"sAMAccountName": "old", "Enabled": False}])
        assert len(nodes) == 1
        assert not nodes[0].enabled

    def test_spn_property(self):
        nodes = parse_ad_users([{"sAMAccountName": "svc", "servicePrincipalName": "HTTP/web.test"}])
        assert nodes[0].properties["spn"] == "HTTP/web.test"


class TestADGroupParser:
    def test_parse_groups(self):
        data = [
            {"group_name": "Admins", "member": "user1"},
            {"group_name": "Admins", "member": "user2"},
            {"group_name": "Users", "member": "user3"},
        ]
        nodes, edges = parse_ad_groups(data)
        assert len(nodes) == 2
        assert len(edges) == 3
        assert all(e.edge_type == EdgeType.MEMBER_OF for e in edges)

    def test_deduplicates_groups(self):
        data = [
            {"group_name": "Team", "member": "a"},
            {"group_name": "Team", "member": "b"},
        ]
        nodes, _ = parse_ad_groups(data)
        assert len(nodes) == 1


class TestBuildADGraph:
    def test_build_from_lists(self):
        users = [{"sAMAccountName": "user1"}, {"sAMAccountName": "user2"}]
        groups = [{"group_name": "Staff", "member": "user1"}]
        graph = build_ad_graph(users, groups)
        assert graph.node_count >= 3
        assert graph.edge_count >= 1

    def test_marks_hvt(self):
        users = [{"sAMAccountName": "admin1"}]
        groups = [{"group_name": "Domain Admins", "member": "admin1"}]
        graph = build_ad_graph(users, groups)
        hvt = graph.get_high_value_targets()
        assert any(n.name == "Domain Admins" for n in hvt)

    def test_spn_edges(self):
        users = [{"sAMAccountName": "svc", "servicePrincipalName": "MSSQLSvc/db.test"}]
        groups = []
        graph = build_ad_graph(users, groups)
        edges = graph.get_outgoing(f"user:svc@corp.test")
        spn_edges = [e for e in edges if e.edge_type == EdgeType.HAS_SPN]
        assert len(spn_edges) == 1


class TestAzureParser:
    def test_parse_roles(self):
        data = [
            {"roleName": "Global Administrator", "principalName": "admin@contoso.test", "principalType": "User"},
            {"roleName": "Reader", "principalName": "viewer@contoso.test", "principalType": "User"},
        ]
        graph = parse_azure_roles(data)
        assert graph.node_count >= 4

    def test_hvt_roles(self):
        data = [{"roleName": "Global Administrator", "principalName": "admin@contoso.test", "principalType": "User"}]
        graph = parse_azure_roles(data)
        hvt = graph.get_high_value_targets()
        assert len(hvt) >= 1


class TestAWSParser:
    def test_parse_iam(self):
        data = [
            {"type": "user", "name": "dev", "policies": ["ReadOnlyAccess"]},
            {"type": "role", "name": "AdminRole", "trust_policy": {"Statement": []}, "policies": []},
        ]
        graph = parse_aws_iam(data)
        assert graph.node_count >= 2

    def test_admin_role_hvt(self):
        data = [{"type": "role", "name": "AdminRole", "trust_policy": {"Statement": []}, "policies": []}]
        graph = parse_aws_iam(data)
        node = graph.get_node("aws_role:adminrole@123456789012")
        assert node is not None

    def test_trust_policy_edges(self):
        data = [{
            "type": "role", "name": "WebRole",
            "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:user/deployer"}, "Action": "sts:AssumeRole"}]},
            "policies": [],
        }]
        graph = parse_aws_iam(data)
        assert graph.edge_count >= 1
