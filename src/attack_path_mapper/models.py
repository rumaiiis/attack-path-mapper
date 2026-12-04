"""Data models for identity graph nodes, edges, attack paths, and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class NodeType(Enum):
    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"
    SERVICE_ACCOUNT = "service_account"
    OU = "ou"
    GPO = "gpo"
    AZURE_ROLE = "azure_role"
    AZURE_APP = "azure_app"
    AZURE_SP = "azure_sp"
    AWS_ROLE = "aws_role"
    AWS_POLICY = "aws_policy"
    HIGH_VALUE_TARGET = "high_value_target"


class EdgeType(Enum):
    MEMBER_OF = "MemberOf"
    ADMIN_TO = "AdminTo"
    HAS_SESSION = "HasSession"
    CAN_RDPINTO = "CanRDPInto"
    CAN_PSREMOTE = "CanPSRemote"
    OWNS = "Owns"
    GENERIC_ALL = "GenericAll"
    GENERIC_WRITE = "GenericWrite"
    WRITE_DACL = "WriteDacl"
    WRITE_OWNER = "WriteOwner"
    FORCE_CHANGE_PASSWORD = "ForceChangePassword"
    ADD_MEMBER = "AddMember"
    ALLOWED_TO_DELEGATE = "AllowedToDelegate"
    HAS_SPN = "HasSPN"
    AZURE_ROLE_ASSIGNMENT = "AzureRoleAssignment"
    AZURE_APP_ADMIN = "AzureAppAdmin"
    AWS_ASSUME_ROLE = "AWSAssumeRole"
    AWS_POLICY_ATTACHED = "AWSPolicyAttached"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Node:
    id: str
    name: str
    node_type: NodeType
    domain: str = ""
    properties: dict = field(default_factory=dict)
    is_high_value: bool = False
    enabled: bool = True

    @property
    def display_name(self) -> str:
        if self.domain:
            return f"{self.name}@{self.domain}"
        return self.name


@dataclass
class Edge:
    source_id: str
    target_id: str
    edge_type: EdgeType
    properties: dict = field(default_factory=dict)
    is_transitive: bool = False


@dataclass
class AttackPath:
    nodes: list[str]
    edges: list[Edge]
    source_node: str
    target_node: str
    risk_score: float = 0.0
    description: str = ""

    @property
    def length(self) -> int:
        return len(self.edges)


@dataclass
class Finding:
    title: str
    description: str
    severity: Severity
    affected_nodes: list[str] = field(default_factory=list)
    attack_path: Optional[AttackPath] = None
    remediation: str = ""
    technique_id: str = ""
