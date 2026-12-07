"""RangerAdmin.apply / drift against a test fixture through the Ranger Admin HTTP API."""

import copy
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.ranger.fake_ranger import PASSWORD, USERNAME, FakeRanger
from warpy.ranger.admin import RangerAdmin, RangerAdminError
from warpy.ranger.compiler import compile_bundle, compile_ranger_policies, load_governance

REFERENCE = Path(__file__).parents[2] / "src/warpy/reference/claims/governance.yaml"


@pytest.fixture
def ranger():
    fake = FakeRanger()
    with TestClient(fake.app) as client:
        yield fake, client


@pytest.fixture(scope="module")
def gov() -> dict:
    return load_governance(REFERENCE)


def admin_for(client: httpx.Client, **kwargs) -> RangerAdmin:
    return RangerAdmin(str(client.base_url), USERNAME, PASSWORD, client=client, **kwargs)


def test_apply_to_empty_ranger(ranger, gov):
    fake, client = ranger
    bundle = compile_bundle(gov, version="v1")
    summary = admin_for(client).apply(bundle)
    assert set(fake.servicedefs) == {"agent-tools", "agent-data"}
    assert set(fake.services) == {"agent-tools", "agent-data"}
    # Ranger refuses policies naming unknown principals, so apply registers them first.
    assert {"claims-adjusters", "claims-quality"} <= fake.groups
    assert {"dep-claims-assistant", "dep-doc-specialist", "warpy-policy-probe"} <= fake.users
    assert admin_for(client).ensure_principals(bundle) == []  # idempotent
    compiled = compile_ranger_policies(bundle)
    assert len(summary["created"]) == len(compiled["agent-tools"]) + len(compiled["agent-data"])
    assert summary["updated"] == summary["deleted"] == []
    assert admin_for(client).drift(bundle) == []
    assert admin_for(client).policy_versions(bundle) == {str(policy["id"]): 1 for policy in fake.policies.values()}


def test_reapply_updates_version_labels_only(ranger, gov):
    _, client = ranger
    admin = admin_for(client)
    admin.apply(compile_bundle(gov, version="v1"))
    v2 = compile_bundle(gov, version="v2")
    assert any("expected warpy-version-v2" in line for line in admin.drift(v2))
    summary = admin.apply(v2)
    assert summary["created"] == summary["deleted"] == []
    assert admin.drift(v2) == []


def test_apply_regrouped_rules_and_deletes_stale(ranger, gov):
    """Changing the members of a group replaces its policy without duplicate resources."""
    fake, client = ranger
    admin = admin_for(client)
    v1 = compile_bundle(gov, version="v1")
    rule = next(policy for policy in v1.policies if policy.id == "tools:adjusters-use-claims-tools")
    v1.policies.append(rule.model_copy(update={"id": "tools:reviewers", "groups": ["claim-reviewers"]}))
    admin.apply(v1)
    v2 = compile_bundle(gov, version="v2")
    summary = admin.apply(v2)
    assert summary["deleted"] == ["agent-tools/warpy.acme.tools:adjusters-use-claims-tools+tools:reviewers"]
    assert summary["created"] == ["agent-tools/warpy.acme.tools:adjusters-use-claims-tools"]
    assert admin.drift(v2) == []
    assert all("tools:reviewers" not in p["name"] for p in fake.policies.values())


def test_drift_finds_manual_changes(ranger, gov):
    fake, client = ranger
    admin = admin_for(client)
    bundle = compile_bundle(gov, version="v1")
    admin.apply(bundle)
    by_name = {p["name"]: p for p in fake.policies.values()}
    by_name["warpy.acme.tools:adjusters-use-claims-tools"]["policyItems"][0]["groups"].append("interns")
    del fake.policies[by_name["warpy.acme.tools:deny-claims-payout-and-export"]["id"]]
    stray = copy.deepcopy(by_name["warpy.acme.data:quality-reads-claims"])
    stray.update(id=999, name="warpy.acme.hand-made", resources={"tenant": {"values": ["acme"]}, "dataset": {"values": ["*"]}})
    fake.policies[999] = stray
    drift = admin.drift(bundle)
    assert "agent-tools/warpy.acme.tools:adjusters-use-claims-tools: policyItems differs from the bundle" in drift
    assert "agent-tools/warpy.acme.tools:deny-claims-payout-and-export: missing in Ranger" in drift
    assert "agent-data/warpy.acme.hand-made: in Ranger but not in the bundle" in drift
    admin.apply(bundle)
    assert admin.drift(bundle) == []
    assert 999 not in fake.policies


def test_other_tenants_and_unlabelled_policies_are_left_alone(ranger, gov):
    fake, client = ranger
    admin = admin_for(client)
    admin.apply(compile_bundle(gov, version="v1"))
    globex = copy.deepcopy(gov)
    globex["tenant"] = "globex"
    admin.apply(compile_bundle(globex, version="g1"))
    manual = {
        "service": "agent-tools",
        "name": "all - tenant, server, tool",
        "policyLabels": [],
        "resources": {"tenant": {"values": ["*"]}, "server": {"values": ["*"]}, "tool": {"values": ["*"]}},
        "policyItems": [],
    }
    fake.policies[500] = {**manual, "id": 500}
    summary = admin.apply(compile_bundle(gov, version="v2"))
    assert summary["deleted"] == []
    assert 500 in fake.policies
    assert any(p["name"].startswith("warpy.globex.") for p in fake.policies.values())


def test_apply_trino_policies_when_configured(ranger, gov):
    fake, client = ranger
    fake.servicedefs["trino"] = {"name": "trino"}  # built into Ranger 2.5+
    admin = admin_for(client, trino_service="trino")
    bundle = compile_bundle(gov, version="v1")
    summary = admin.apply(bundle)
    assert fake.services["trino"]["configs"]["jdbc.driverClassName"] == "io.trino.jdbc.TrinoDriver"
    assert fake.services["trino"]["configs"]["create.default.policy.per.hierarchy"] == "false"
    assert "trino/warpy.acme.mask.claims.claimant_phone" in summary["created"]
    assert "trino/warpy.shared.execute" in summary["created"]
    assert admin.drift(bundle) == []
    policy_versions = admin.policy_versions(bundle)
    assert admin.apply(bundle) == {"created": [], "updated": [], "deleted": []}
    assert admin.policy_versions(bundle) == policy_versions


def test_conflict_preserves_preexisting_trino_default_on_retry(ranger, gov):
    fake, client = ranger
    fake.servicedefs["trino"] = {"name": "trino"}
    response = client.post(
        "/service/public/v2/api/service", auth=(USERNAME, PASSWORD),
        json={"name": "trino", "type": "trino", "description": "resource owner's service", "configs": {}},
    )
    assert response.status_code == 200
    original_policies = copy.deepcopy(fake.policies)
    original_service = copy.deepcopy(fake.services["trino"])
    admin = admin_for(client, trino_service="trino")
    bundle = compile_bundle(gov, version="v1")

    for _ in range(2):
        with pytest.raises(RangerAdminError, match="trino/all - queryid conflicts with the bundle"):
            admin.apply(bundle)
    assert fake.policies == original_policies
    assert fake.services["trino"] == original_service
    assert "trino/all - queryid conflicts with the bundle and is not managed by Warpy" in admin.drift(bundle)


def test_wrong_password_raises(ranger, gov):
    _, client = ranger
    with pytest.raises(RangerAdminError, match="HTTP 401"):
        RangerAdmin(str(client.base_url), USERNAME, "wrong", client=client).apply(compile_bundle(gov, version="v1"))


def test_unreachable_ranger_raises(gov):
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Ranger is offline")

    with httpx.Client(transport=httpx.MockTransport(unreachable)) as client:
        admin = RangerAdmin("http://ranger", USERNAME, PASSWORD, client=client)
        with pytest.raises(RangerAdminError, match="unreachable"):
            admin.drift(compile_bundle(gov, version="v1"))
