"""Tests for synthetic data generation."""

import json
import tempfile
from pathlib import Path

from attack_path_mapper.mock_data import (
    generate_ad_groups,
    generate_ad_users,
    generate_aws_iam,
    generate_azure_roles,
    write_sample_data,
)


class TestMockData:
    def test_ad_users_not_empty(self):
        users = generate_ad_users()
        assert len(users) >= 5

    def test_ad_users_have_required_fields(self):
        for user in generate_ad_users():
            assert "sAMAccountName" in user
            assert "Enabled" in user

    def test_ad_groups_not_empty(self):
        groups = generate_ad_groups()
        assert len(groups) >= 5

    def test_ad_groups_have_required_fields(self):
        for group in generate_ad_groups():
            assert "group_name" in group
            assert "member" in group

    def test_azure_roles_not_empty(self):
        roles = generate_azure_roles()
        assert len(roles) >= 3

    def test_azure_roles_have_required_fields(self):
        for role in generate_azure_roles():
            assert "roleName" in role
            assert "principalName" in role

    def test_aws_iam_not_empty(self):
        iam = generate_aws_iam()
        assert len(iam) >= 3

    def test_aws_iam_have_type(self):
        for item in generate_aws_iam():
            assert item.get("type") in ("user", "role")

    def test_synthetic_domains(self):
        for user in generate_ad_users():
            dn = user.get("distinguishedName", "")
            if dn:
                assert ".test" in dn or "corp" in dn.lower()

    def test_write_sample_data(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = write_sample_data(tmpdir)
            assert len(paths) == 4
            for name, path in paths.items():
                p = Path(path)
                assert p.exists()
                data = json.loads(p.read_text())
                assert isinstance(data, list)
                assert len(data) > 0
