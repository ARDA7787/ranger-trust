"""RangerAdmin.apply / drift against a fake Ranger Admin served over real HTTP."""

import copy
from pathlib import Path

import pytest

from tests.ranger.fake_ranger import PASSWORD, USERNAME, FakeRanger, RunningServer
from warpy.ranger.admin import RangerAdmin, RangerAdminError
from warpy.ranger.compiler import compile_bundle, compile_ranger_policies, load_governance

REFERENCE = Path(__file__).parents[2] / "src/warpy/reference/claims/governance.yaml"


@pytest.fixture
def ranger():
    fake = FakeRanger()
    with RunningServer(fake.app) as server:
        yield fake, server.url


@pytest.fixture(scope="module")
def gov() -> dict:
    return load_governance(REFERENCE)


def admin_for(url: str, **kwargs) -> RangerAdmin:
    return RangerAdmin(url, USERNAME, PASSWORD, **kwargs)


def test_apply_to_empty_ranger(ranger, gov):
    fake, url = ranger
    bundle = compile_bundle(gov, version="v1")
    summary = admin_for(url).apply(bundle)
    assert set(fake.servicedefs) == {"agent-tools", "agent-data"}
    assert set(fake.services) == {"agent-tools", "agent-data"}
    # Ranger refuses policies naming unknown principals, so apply registers them first.
    assert {"claims-adjusters", "claims-quality"} <= fake.groups
    assert fake.users == {"dep-claims-assistant", "dep-doc-specialist", "dep-nightly-report"}
    assert admin_for(url).ensure_principals(bundle) == []  # idempotent
    compiled = compile_ranger_policies(bundle)
    assert len(summary["created"]) == len(compiled["agent-tools"]) + len(compiled["agent-data"])
    assert summary["updated"] == summary["deleted"] == []
    assert admin_for(url).drift(bundle) == []


def test_reapply_updates_version_labels_only(ranger, gov):
    _, url = ranger
    admin = admin_for(url)
    admin.apply(compile_bundle(gov, version="v1"))
    v2 = compile_bundle(gov, version="v2")
    assert any("expected warpy-version-v2" in line for line in admin.drift(v2))
    summary = admin.apply(v2)
    assert summary["created"] == summary["deleted"] == []
    assert admin.drift(v2) == []


def test_apply_regrouped_rules_and_deletes_stale(ranger, gov):
    """Dropping the nightly rule leaves the quality rule alone on the same resources: delete-then-create avoids a clash."""
    fake, url = ranger
    admin = admin_for(url)
    admin.apply(compile_bundle(gov, version="v1"))
    changed = copy.deepcopy(gov)
    changed["tool_access"] = [r for r in changed["tool_access"] if r["name"] != "nightly-deployment-tools"]
    v2 = compile_bundle(changed, version="v2")
    summary = admin.apply(v2)
    assert summary["deleted"] == ["agent-tools/warpy.acme.tools:quality-mandates-read-claims+tools:nightly-deployment-tools"]
    assert summary["created"] == ["agent-tools/warpy.acme.tools:quality-mandates-read-claims"]
    assert admin.drift(v2) == []
    assert all("nightly-deployment-tools" not in p["name"] for p in fake.policies.values())


def test_drift_finds_manual_changes(ranger, gov):
    fake, url = ranger
    admin = admin_for(url)
    bundle = compile_bundle(gov, version="v1")
    admin.apply(bundle)
    by_name = {p["name"]: p for p in fake.policies.values()}
    by_name["warpy.acme.tools:adjusters-use-claims-tools"]["policyItems"][0]["groups"].append("interns")
    del fake.policies[by_name["warpy.acme.tools:nobody-exports-claim-files"]["id"]]
    stray = copy.deepcopy(by_name["warpy.acme.data:quality-reads-claims"])
    stray.update(id=999, name="warpy.acme.hand-made", resources={"tenant": {"values": ["acme"]}, "dataset": {"values": ["*"]}})
    fake.policies[999] = stray
    drift = admin.drift(bundle)
    assert "agent-tools/warpy.acme.tools:adjusters-use-claims-tools: policyItems differs from the bundle" in drift
    assert "agent-tools/warpy.acme.tools:nobody-exports-claim-files: missing in Ranger" in drift
    assert "agent-data/warpy.acme.hand-made: in Ranger but not in the bundle" in drift
    admin.apply(bundle)
    assert admin.drift(bundle) == []
    assert 999 not in fake.policies


def test_other_tenants_and_unlabelled_policies_are_left_alone(ranger, gov):
    fake, url = ranger
    admin = admin_for(url)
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
    fake, url = ranger
    fake.servicedefs["trino"] = {"name": "trino"}  # built into Ranger 2.5+
    admin = admin_for(url, trino_service="trino")
    bundle = compile_bundle(gov, version="v1")
    summary = admin.apply(bundle)
    assert fake.services["trino"]["configs"]["jdbc.driverClassName"] == "io.trino.jdbc.TrinoDriver"
    assert "trino/warpy.acme.mask.claims.claimant_phone" in summary["created"]
    assert admin.drift(bundle) == []


def test_wrong_password_raises(ranger, gov):
    _, url = ranger
    with pytest.raises(RangerAdminError, match="HTTP 401"):
        RangerAdmin(url, USERNAME, "wrong").apply(compile_bundle(gov, version="v1"))


def test_unreachable_ranger_raises(gov):
    from tests.ranger.fake_ranger import free_port

    admin = RangerAdmin(f"http://127.0.0.1:{free_port()}", USERNAME, PASSWORD, timeout=2)
    with pytest.raises(RangerAdminError, match="unreachable"):
        admin.drift(compile_bundle(gov, version="v1"))
