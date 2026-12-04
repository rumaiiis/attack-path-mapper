"""Generate synthetic AD/cloud environment data for demos and testing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def generate_ad_users(domain: str = "corp.test") -> list[dict[str, Any]]:
    """Generate synthetic AD user export."""
    users = [
        {"sAMAccountName": "jsmith", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "", "distinguishedName": f"CN=John Smith,OU=IT,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-09-15T10:30:00Z", "lastLogon": "2026-11-28T08:15:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "agarcia", "Enabled": True, "adminCount": 1,
         "servicePrincipalName": "", "distinguishedName": f"CN=Ana Garcia,OU=Admins,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-10-01T14:00:00Z", "lastLogon": "2026-11-29T09:00:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "svc_backup", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "backup/fs01.corp.test", "distinguishedName": f"CN=Backup Service,OU=ServiceAccounts,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2025-03-10T00:00:00Z", "lastLogon": "2026-11-30T02:00:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "svc_sql", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "MSSQLSvc/db01.corp.test:1433", "distinguishedName": f"CN=SQL Service,OU=ServiceAccounts,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2024-11-20T00:00:00Z", "lastLogon": "2026-11-30T04:00:00Z",
         "TrustedForDelegation": True},
        {"sAMAccountName": "bwilson", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "", "distinguishedName": f"CN=Bob Wilson,OU=HR,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-08-20T11:00:00Z", "lastLogon": "2026-11-27T16:30:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "clee", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "", "distinguishedName": f"CN=Chris Lee,OU=Engineering,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-07-15T09:00:00Z", "lastLogon": "2026-11-29T17:00:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "svc_web", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "HTTP/web01.corp.test", "distinguishedName": f"CN=Web Service,OU=ServiceAccounts,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2025-06-01T00:00:00Z", "lastLogon": "2026-11-30T01:00:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "dkim", "Enabled": False, "adminCount": 1,
         "servicePrincipalName": "", "distinguishedName": f"CN=David Kim,OU=Admins,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-01-10T00:00:00Z", "lastLogon": "2026-06-15T10:00:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "web_admin", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "", "distinguishedName": f"CN=Web Admin,OU=IT,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-10-05T08:00:00Z", "lastLogon": "2026-11-30T07:00:00Z",
         "TrustedForDelegation": False},
        {"sAMAccountName": "helpdesk1", "Enabled": True, "adminCount": 0,
         "servicePrincipalName": "", "distinguishedName": f"CN=Helpdesk User,OU=IT,DC={domain.split('.')[0]},DC={domain.split('.')[1]}",
         "pwdLastSet": "2026-09-25T13:00:00Z", "lastLogon": "2026-11-29T15:00:00Z",
         "TrustedForDelegation": False},
    ]
    return users


def generate_ad_groups(domain: str = "corp.test") -> list[dict[str, Any]]:
    """Generate synthetic AD group membership data."""
    groups = [
        {"group_name": "Domain Admins", "member": "agarcia"},
        {"group_name": "Domain Admins", "member": "dkim"},
        {"group_name": "Server Operators", "member": "svc_backup"},
        {"group_name": "Server Operators", "member": "web_admin"},
        {"group_name": "IT Staff", "member": "jsmith"},
        {"group_name": "IT Staff", "member": "web_admin"},
        {"group_name": "IT Staff", "member": "helpdesk1"},
        {"group_name": "Helpdesk", "member": "helpdesk1"},
        {"group_name": "Helpdesk", "member": "jsmith"},
        {"group_name": "Server Operators", "member": "IT Staff"},
        {"group_name": "Engineering", "member": "clee"},
        {"group_name": "Engineering", "member": "bwilson"},
        {"group_name": "HR", "member": "bwilson"},
        {"group_name": "SQL Admins", "member": "svc_sql"},
        {"group_name": "SQL Admins", "member": "agarcia"},
        {"group_name": "Backup Operators", "member": "svc_backup"},
    ]
    return groups


def generate_azure_roles(tenant: str = "contoso.test") -> list[dict[str, Any]]:
    """Generate synthetic Azure/Entra role assignment data."""
    return [
        {"roleName": "Global Administrator", "principalName": "admin@contoso.test",
         "principalType": "User", "scope": "/", "assignmentType": "direct"},
        {"roleName": "Global Administrator", "principalName": "breakglass@contoso.test",
         "principalType": "User", "scope": "/", "assignmentType": "direct"},
        {"roleName": "Application Administrator", "principalName": "appadmin@contoso.test",
         "principalType": "User", "scope": "/", "assignmentType": "direct"},
        {"roleName": "User Access Administrator", "principalName": "iam-team@contoso.test",
         "principalType": "Group", "scope": "/subscriptions/sub-001", "assignmentType": "direct"},
        {"roleName": "Privileged Role Administrator", "principalName": "admin@contoso.test",
         "principalType": "User", "scope": "/", "assignmentType": "direct"},
        {"roleName": "Exchange Administrator", "principalName": "mailadmin@contoso.test",
         "principalType": "User", "scope": "/", "assignmentType": "direct"},
        {"roleName": "Helpdesk Administrator", "principalName": "helpdesk-sp",
         "principalType": "ServicePrincipal", "scope": "/", "assignmentType": "direct"},
        {"roleName": "Reader", "principalName": "analyst@contoso.test",
         "principalType": "User", "scope": "/subscriptions/sub-001", "assignmentType": "direct"},
    ]


def generate_aws_iam(account: str = "123456789012") -> list[dict[str, Any]]:
    """Generate synthetic AWS IAM data."""
    return [
        {"type": "user", "name": "deploy-bot", "arn": f"arn:aws:iam::{account}:user/deploy-bot",
         "access_keys": [{"id": "AKIAEXAMPLE001"}], "mfa_enabled": False,
         "policies": [
             {"name": "AdministratorAccess", "policy_document": {
                 "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
         ]},
        {"type": "user", "name": "dev-user", "arn": f"arn:aws:iam::{account}:user/dev-user",
         "access_keys": [{"id": "AKIAEXAMPLE002"}], "mfa_enabled": True,
         "policies": ["PowerUserAccess"]},
        {"type": "role", "name": "LambdaExecRole", "arn": f"arn:aws:iam::{account}:role/LambdaExecRole",
         "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
         "policies": [
             {"name": "s3-full", "policy_document": {
                 "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}},
         ]},
        {"type": "role", "name": "AdminRole", "arn": f"arn:aws:iam::{account}:role/AdminRole",
         "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:user/deploy-bot"}, "Action": "sts:AssumeRole"}]},
         "policies": ["AdministratorAccess"]},
        {"type": "user", "name": "readonly-audit", "arn": f"arn:aws:iam::{account}:user/readonly-audit",
         "access_keys": [], "mfa_enabled": True,
         "policies": ["ReadOnlyAccess"]},
    ]


def write_sample_data(output_dir: str | Path) -> dict[str, str]:
    """Write all sample data files and return paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    paths = {}

    users_path = out / "ad_users.json"
    users_path.write_text(json.dumps(generate_ad_users(), indent=2), encoding="utf-8")
    paths["ad_users"] = str(users_path)

    groups_path = out / "ad_groups.json"
    groups_path.write_text(json.dumps(generate_ad_groups(), indent=2), encoding="utf-8")
    paths["ad_groups"] = str(groups_path)

    azure_path = out / "azure_roles.json"
    azure_path.write_text(json.dumps(generate_azure_roles(), indent=2), encoding="utf-8")
    paths["azure_roles"] = str(azure_path)

    aws_path = out / "aws_iam.json"
    aws_path.write_text(json.dumps(generate_aws_iam(), indent=2), encoding="utf-8")
    paths["aws_iam"] = str(aws_path)

    return paths
