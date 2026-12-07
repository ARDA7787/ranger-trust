"""Shape of the compiled Ranger policy JSON, checked against the shipped service definitions."""

import json
from pathlib import Path

import pytest

from warpy.ranger.admin import _load_servicedefs
from warpy.ranger.compiler import compile_bundle, compile_ranger_policies, load_governance
from warpy.ranger.pdp import RESOURCE_LEVELS

ROOT = Path(__file__).parents[2]
REFERENCE = ROOT / "src/warpy/reference/claims/governance.yaml"
SERVICEDEFS = {definition['name']: definition for definition in _load_servicedefs()}


@pytest.fixture(scope="module")
def ranger():
    bundle = compile_bundle(load_governance(REFERENCE), version="20261204.153000-abcdef12")
    return compile_ranger_policies(bundle)


def by_name(policies: list[dict]) -> dict[str, dict]:
    return {p["name"]: p for p in policies}


def test_services_present(ranger):
    assert set(ranger) == {"agent-tools", "agent-data", "trino"}


def test_every_policy_is_labelled_with_the_version(ranger):
    for policies in ranger.values():
        for policy in policies:
            if policy["name"].startswith("warpy.shared."):
                assert policy["policyLabels"] == ["warpy"]
                continue
            assert policy["policyLabels"] == ["warpy", "warpy-tenant-acme", "warpy-version-20261204.153000-abcdef12"]
            assert "20261204.153000-abcdef12" in policy["description"]
            assert policy["isEnabled"] is True


def test_tool_policy_shape(ranger):
    policy = by_name(ranger["agent-tools"])["warpy.acme.tools:adjusters-use-claims-tools"]
    assert policy["service"] == "agent-tools"
    assert policy["policyType"] == 0
    assert {"get_claim", "read_documents", "send_summary"} <= set(policy["resources"]["tool"]["values"])
    assert not policy["resources"]["tool"]["isExcludes"]
    assert not policy["resources"]["tool"]["isRecursive"]
    assert policy["resources"]["tenant"]["values"] == ["acme"]
    [item] = policy["policyItems"]
    assert item["groups"] == ["claims-adjusters"]
    assert item["accesses"] == [{"type": "invoke", "isAllowed": True}]
    assert policy["resources"]["purpose"]["values"] == ["v-claim-review"]
    assert item["conditions"] == []
    assert policy["denyPolicyItems"] == []


def test_policies_with_same_resources_are_merged(ranger):
    """Ranger refuses two policies with identical resources, so they share one policy."""
    bundle = compile_bundle(load_governance(REFERENCE), version="v")
    rule = next(policy for policy in bundle.policies if policy.id == "tools:adjusters-use-claims-tools")
    bundle.policies.append(rule.model_copy(update={"id": "tools:reviewers", "groups": ["claim-reviewers"]}))
    compiled = compile_ranger_policies(bundle)
    merged = by_name(compiled["agent-tools"])["warpy.acme.tools:adjusters-use-claims-tools+tools:reviewers"]
    assert [item["groups"] for item in merged["policyItems"]] == [["claims-adjusters"], ["claim-reviewers"]]
    for service in ("agent-tools", "agent-data"):
        signatures = [json.dumps(p["resources"], sort_keys=True) for p in compiled[service]]
        assert len(signatures) == len(set(signatures))


def test_deny_and_delegate(ranger):
    names = by_name(ranger["agent-tools"])
    deny = names["warpy.acme.tools:deny-claims-payout-and-export"]
    assert deny["policyItems"] == []
    assert deny["denyPolicyItems"][0]["groups"] == ["public"]
    delegate = names["warpy.acme.delegate:dep-claims-assistant-delegates"]
    assert delegate["resources"]["server"]["values"] == ["*"]
    [item] = delegate["policyItems"]
    assert item["users"] == ["dep-claims-assistant"]
    assert item["accesses"] == [{"type": "delegate", "isAllowed": True}]
    assert delegate["resources"]["target_deployment"]["values"] == ["v-dep-doc-specialist"]
    assert item["conditions"] == []


def test_data_policy_shape(ranger):
    policy = by_name(ranger["agent-data"])["warpy.acme.data:quality-reads-claims"]
    assert policy["resources"]["dataset"]["values"] == ["claims"]
    assert policy["policyItems"][0]["accesses"] == [{"type": "select", "isAllowed": True}]


@pytest.mark.parametrize("service", ["agent-tools", "agent-data"])
def test_policies_only_use_what_the_service_def_declares(ranger, service):
    servicedef = SERVICEDEFS[service]
    resources = {r["name"] for r in servicedef["resources"]}
    accesses = {a["name"] for a in servicedef["accessTypes"]}
    conditions = {c["name"] for c in servicedef["policyConditions"]}
    for policy in ranger[service]:
        assert set(policy["resources"]) <= resources
        for item in policy.get("policyItems", []) + policy.get("denyPolicyItems", []):
            assert {a["type"] for a in item["accesses"]} <= accesses
            assert {c["type"] for c in item["conditions"]} <= conditions


def test_service_defs_use_policy_resource_levels_for_runtime_context():
    for service, levels in RESOURCE_LEVELS.items():
        definition = SERVICEDEFS[service]
        assert tuple(r["name"] for r in definition["resources"]) == levels
        assert definition["options"]["rrnResourceSepChar"] == "/"
        assert definition["policyConditions"] == []


def test_trino_row_filters(ranger):
    names = by_name(ranger["trino"])
    rows = names["warpy.acme.rows.claims"]
    assert rows["policyType"] == 2
    assert rows["resources"]["table"]["values"] == ["claims"]
    assert rows["resources"]["schema"]["values"] == ["acme"]
    [item] = rows["rowFilterPolicyItems"]
    assert item["groups"] == ["public"]
    predicate = item["rowFilterInfo"]["filterExpr"]
    assert predicate.startswith("case_id IN (SELECT resource_key FROM")
    assert "read_principal = current_user" in predicate
    assert "revoked_at IS NULL" in predicate and "expires_at > current_timestamp" in predicate
    assert "tenant = 'acme' AND dataset = 'claims'" in predicate
    assert names["warpy.shared.binding-scope"]["rowFilterPolicyItems"][0]["rowFilterInfo"]["filterExpr"] in predicate
    assert "warpy.acme.rows.attachments" in names


def test_trino_mask_types(ranger):
    names = by_name(ranger["trino"])
    phone = names["warpy.acme.mask.claims.claimant_phone"]
    assert phone["policyType"] == 1
    assert phone["resources"]["column"]["values"] == ["claimant_phone"]
    partial, redact = phone["dataMaskPolicyItems"]
    assert "warpy:acme:claim-review:" in partial["conditions"][0]["values"][0]
    assert "warpy:acme:quality-sampling:" in redact["conditions"][0]["values"][0]
    assert partial["dataMaskInfo"] == {"dataMaskType": "CUSTOM", "valueExpr": "'***' || substr({col}, -4)"}
    assert redact["dataMaskInfo"] == {"dataMaskType": "CUSTOM", "valueExpr": "'***'"}
    email = names["warpy.acme.mask.claims.claimant_email"]
    assert {i["dataMaskInfo"]["dataMaskType"] for i in email["dataMaskPolicyItems"]} == {"CUSTOM"}
    assert "warpy.acme.mask.claims.amount" not in names  # no purpose masks it


def test_trino_null_mask_and_denied_dataset():
    gov = load_governance(REFERENCE)
    gov["purposes"]["claim-review"]["masks"]["claims"]["amount"] = "null"
    names = by_name(compile_ranger_policies(compile_bundle(gov, version="v"))["trino"])
    [item] = names["warpy.acme.mask.claims.amount"]["dataMaskPolicyItems"]
    assert item["dataMaskInfo"] == {"dataMaskType": "MASK_NULL"}
    deny = names["warpy.acme.select.attachments"]
    assert "warpy:acme:quality-sampling:" in deny["denyPolicyItems"][0]["conditions"][0]["values"][0]

def test_trino_policy_probe_is_only_available_to_the_reserved_identity(ranger):
    names = by_name(ranger["trino"])
    marker = names["warpy.acme.probe.mask"]["dataMaskPolicyItems"][0]
    assert marker["dataMaskInfo"] == {"dataMaskType": "CUSTOM", "valueExpr": "'20261204.153000-abcdef12'"}
    condition = names["warpy.acme.probe.select"]["policyItems"][0]["conditions"][0]
    assert "warpy:acme:ranger-probe:" in condition["values"][0]
    claim_permissions = names["warpy.acme.select.claims"]["policyItems"]
    assert all("ranger-probe" not in str(item) for item in claim_permissions)
