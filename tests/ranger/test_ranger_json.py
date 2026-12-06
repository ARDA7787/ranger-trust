"""Shape of the compiled Ranger policy JSON, checked against the shipped service definitions."""

import json
from pathlib import Path

import pytest

from warpy.ranger.compiler import compile_bundle, compile_ranger_policies, load_governance

ROOT = Path(__file__).parents[2]
REFERENCE = ROOT / "src/warpy/reference/claims/governance.yaml"
SERVICEDEFS = {
    "agent-tools": json.loads((ROOT / "deploy/ranger/agent-tools-servicedef.json").read_text()),
    "agent-data": json.loads((ROOT / "deploy/ranger/agent-data-servicedef.json").read_text()),
}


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
            assert policy["policyLabels"] == ["warpy", "warpy-tenant-acme", "warpy-version-20261204.153000-abcdef12"]
            assert "20261204.153000-abcdef12" in policy["description"]
            assert policy["isEnabled"] is True


def test_tool_policy_shape(ranger):
    policy = by_name(ranger["agent-tools"])["warpy.acme.tools:adjusters-use-claims-tools"]
    assert policy["service"] == "agent-tools"
    assert policy["policyType"] == 0
    assert policy["resources"]["tool"] == {
        "values": ["get_claim", "read_documents", "send_summary", "approve_payment"],
        "isExcludes": False,
        "isRecursive": False,
    }
    assert policy["resources"]["tenant"]["values"] == ["acme"]
    [item] = policy["policyItems"]
    assert item["groups"] == ["claims-adjusters"]
    assert item["accesses"] == [{"type": "invoke", "isAllowed": True}]
    assert item["conditions"] == [{"type": "purposes", "values": ["claim-review"]}]
    assert policy["denyPolicyItems"] == []


def test_policies_with_same_resources_are_merged(ranger):
    """Ranger refuses two policies with identical resources, so they share one policy."""
    names = by_name(ranger["agent-tools"])
    merged = names["warpy.acme.tools:quality-mandates-read-claims+tools:nightly-deployment-tools"]
    assert [i["groups"] for i in merged["policyItems"]] == [["claims-quality"], []]
    assert [i["users"] for i in merged["policyItems"]] == [[], ["dep-nightly-report"]]
    for service in ("agent-tools", "agent-data"):
        signatures = [json.dumps(p["resources"], sort_keys=True) for p in ranger[service]]
        assert len(signatures) == len(set(signatures))


def test_deny_and_delegate(ranger):
    names = by_name(ranger["agent-tools"])
    deny = names["warpy.acme.tools:nobody-exports-claim-files"]
    assert deny["policyItems"] == []
    assert deny["denyPolicyItems"][0]["groups"] == ["public"]
    delegate = names["warpy.acme.delegate:dep-claims-assistant-delegates"]
    assert delegate["resources"]["server"]["values"] == ["*"]
    [item] = delegate["policyItems"]
    assert item["users"] == ["dep-claims-assistant"]
    assert item["accesses"] == [{"type": "delegate", "isAllowed": True}]
    assert item["conditions"] == [{"type": "target_deployment", "values": ["dep-doc-specialist"]}]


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
        for item in policy["policyItems"] + policy["denyPolicyItems"]:
            assert {a["type"] for a in item["accesses"]} <= accesses
            assert {c["type"] for c in item["conditions"]} <= conditions


def test_service_defs_use_the_simple_matcher_on_the_right_context_keys():
    tools = {c["name"]: c for c in SERVICEDEFS["agent-tools"]["policyConditions"]}
    assert tools["purposes"]["evaluatorOptions"] == {"CONTEXT_NAME": "purpose"}
    assert tools["target_deployment"]["evaluatorOptions"] == {"CONTEXT_NAME": "target_deployment"}
    for condition in tools.values():
        assert condition["evaluator"].endswith("RangerSimpleMatcher")
    assert [r["name"] for r in SERVICEDEFS["agent-tools"]["resources"]] == ["tenant", "server", "tool"]
    assert [a["name"] for a in SERVICEDEFS["agent-tools"]["accessTypes"]] == ["invoke", "delegate"]
    assert [r["name"] for r in SERVICEDEFS["agent-data"]["resources"]] == ["tenant", "dataset"]


def test_trino_row_filters(ranger):
    names = by_name(ranger["trino"])
    rows = names["warpy.acme.rows.claims"]
    assert rows["policyType"] == 2
    assert rows["resources"]["table"]["values"] == ["claims"]
    assert rows["resources"]["schema"]["values"] == ["acme"]
    [item] = rows["rowFilterPolicyItems"]
    assert item["groups"] == ["public"]
    assert item["rowFilterInfo"]["filterExpr"].startswith("case_id IN (SELECT resource_key FROM")
    assert "warpy.acme.rows.attachments" in names


def test_trino_mask_types(ranger):
    names = by_name(ranger["trino"])
    phone = names["warpy.acme.mask.claims.claimant_phone"]
    assert phone["policyType"] == 1
    assert phone["resources"]["column"]["values"] == ["claimant_phone"]
    masks = {i["groups"][0]: i["dataMaskInfo"]["dataMaskType"] for i in phone["dataMaskPolicyItems"]}
    assert masks == {"warpy-purpose-claim-review": "MASK_SHOW_LAST_4", "warpy-purpose-quality-sampling": "MASK"}
    email = names["warpy.acme.mask.claims.claimant_email"]
    assert {i["dataMaskInfo"]["dataMaskType"] for i in email["dataMaskPolicyItems"]} == {"MASK"}
    assert "warpy.acme.mask.claims.amount" not in names  # no purpose masks it


def test_trino_null_mask_and_denied_dataset():
    gov = load_governance(REFERENCE)
    gov["purposes"]["claim-review"]["masks"]["claims"]["amount"] = "null"
    names = by_name(compile_ranger_policies(compile_bundle(gov, version="v"))["trino"])
    [item] = names["warpy.acme.mask.claims.amount"]["dataMaskPolicyItems"]
    assert item["dataMaskInfo"] == {"dataMaskType": "MASK_NULL"}
    deny = names["warpy.acme.deny.attachments"]
    assert deny["denyPolicyItems"][0]["groups"] == ["warpy-purpose-quality-sampling"]
