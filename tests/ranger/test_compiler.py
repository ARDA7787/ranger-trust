"""Check the governance bundle shape, validation and plan output."""

import copy
import re
from pathlib import Path

import pytest
import yaml

from warpy.core.bundle import DATA_SERVICE, PolicyBundle
from warpy.ranger.compiler import GovernanceError, compile_bundle, diff_bundles, load_governance

REFERENCE = Path(__file__).parents[2] / "src/warpy/reference/claims/governance.yaml"


@pytest.fixture(scope="module")
def gov() -> dict:
    return load_governance(REFERENCE)


@pytest.fixture(scope="module")
def bundle(gov):
    return compile_bundle(gov, version="v1")


def test_bundle_catalog(bundle):
    assert bundle.tenant == "acme"
    assert bundle.grant_defaults.max_active_descendants == 10
    assert set(bundle.purposes) == {"claim-review", "quality-sampling"}
    assert bundle.purposes["claim-review"].version == 3
    assert bundle.purposes["claim-review"].masks == {"claims": {"claimant_phone": "partial", "claimant_email": "redact"}}
    assert bundle.purposes["quality-sampling"].denied_datasets == ["attachments"]
    assert set(bundle.datasets) == {"claims", "attachments"}
    assert bundle.datasets["claims"].resource_type == "case"
    assert set(bundle.mandates) == {"mdt-nightly-quality"}
    mandate = bundle.mandates["mdt-nightly-quality"]
    assert mandate.deployment == "dep-claims-assistant"
    assert mandate.scope.resources == ["case:C-184", "case:C-185", "case:C-200"]


def test_tool_manifests(bundle):
    assert list(bundle.tools) == [
        "claims/get_claim",
        "claims/read_documents",
        "claims/send_summary",
        "claims/approve_payment",
        "claims/export_case",
    ]
    send = bundle.tools["claims/send_summary"]
    assert [a.name for a in send.args] == ["case_id", "recipient", "summary"]  # YAML order
    assert send.recipient_arg == "recipient" and send.risk == "high"
    assert send.audiences == ["claims-mcp", "claims-data"]
    assert bundle.tools["claims/approve_payment"].args[1].type == "number"
    assert bundle.tools["claims/export_case"].risk == "high"
    assert bundle.tools["claims/get_claim"].reads[0].dataset == "claims"


def test_policy_ids_and_shapes(bundle):
    by_id = {p.id: p for p in bundle.policies}
    adjusters = by_id["tools:adjusters-use-claims-tools"]
    assert adjusters.resources == {
        "tenant": ["acme"],
        "server": ["claims"],
        "tool": ["get_claim", "read_documents", "send_summary"],
    }
    assert adjusters.groups == ["claims-adjusters"]
    assert adjusters.conditions == {"purpose": ["claim-review"]}
    assert by_id["tools:assistant-deployment-tools"].users == ["dep-claims-assistant"]
    assert by_id["tools:assistant-deployment-tools"].conditions == {}
    deny = by_id["tools:deny-claims-payout-and-export"]
    assert deny.effect == "deny"
    assert deny.resources["tool"] == ["approve_payment", "export_case"]
    data = by_id["data:claims-deployments-read"]
    assert data.service == DATA_SERVICE and data.access == ["select"]
    delegate = by_id["delegate:dep-claims-assistant-delegates"]
    assert delegate.access == ["delegate"]
    assert delegate.conditions == {"target_deployment": ["dep-doc-specialist"]}
    reader = by_id["delegate:dep-doc-specialist-delegates"]
    assert reader.conditions == {"target_deployment": ["dep-claim-reader"]}


def test_rule_spanning_two_servers_is_split(gov):
    gov = copy.deepcopy(gov)
    gov["connectors"]["mail"] = {"tools": {"send": {"args": {"to": "string"}}}}
    gov["tool_access"].append({"name": "both", "groups": ["g"], "tools": ["claims/get_claim", "mail/send"]})
    ids = [p.id for p in compile_bundle(gov, version="v").policies]
    assert "tools:both:claims" in ids and "tools:both:mail" in ids


def test_default_version_label(gov):
    first, second = compile_bundle(gov), compile_bundle(gov)
    assert re.fullmatch(r"\d{8}\.\d{6}-[0-9a-f]{8}", first.version)
    assert first.version.split("-")[1] == first.content_digest().removeprefix("sha256:")[:8]
    assert first.content_digest() == second.content_digest()


# --- validation errors ---------------------------------------------------------------


def broken(gov: dict, change) -> str:
    gov = copy.deepcopy(gov)
    change(gov)
    with pytest.raises(GovernanceError) as error:
        compile_bundle(gov)
    return str(error.value)


def test_unknown_dataset_in_read(gov):
    message = broken(gov, lambda g: g["connectors"]["claims"]["tools"]["get_claim"]["reads"][0].update(dataset="nope"))
    assert "connectors.claims.tools.get_claim.reads[0]: unknown dataset 'nope'" in message


def test_read_field_not_in_dataset(gov):
    message = broken(gov, lambda g: g["connectors"]["claims"]["tools"]["get_claim"]["reads"][0]["fields"].append("ssn"))
    assert "'ssn' is not a column of 'claims'" in message


def test_unknown_tool_in_purpose(gov):
    message = broken(gov, lambda g: g["purposes"]["claim-review"]["tools"].append("claims/delete_claim"))
    assert "purposes.claim-review.tools: unknown tool 'claims/delete_claim'" in message


def test_unknown_purpose_in_mandate_and_rule(gov):
    def change(g):
        g["mandates"]["mdt-nightly-quality"]["purpose"] = "spying"
        g["tool_access"][0]["purposes"] = ["claim-reveiw"]

    message = broken(gov, change)
    assert "mandates.mdt-nightly-quality.purpose: unknown purpose 'spying'" in message
    assert "tool_access.adjusters-use-claims-tools.purposes: unknown purpose 'claim-reveiw'" in message


def test_mask_on_unknown_column(gov):
    message = broken(gov, lambda g: g["purposes"]["claim-review"]["masks"]["claims"].update(ssn="redact"))
    assert "purposes.claim-review.masks.claims: unknown column 'ssn'" in message


def test_bad_mask_type_and_unknown_key(gov):
    def change(g):
        g["purposes"]["claim-review"]["masks"]["claims"]["claimant_phone"] = "hash"
        g["tool_access"][0]["group"] = ["typo"]

    message = broken(gov, change)
    assert "purposes.claim-review.masks.claims.claimant_phone" in message
    assert "tool_access.0.group: Extra inputs are not permitted" in message


def test_other_cross_reference_errors(gov):
    def change(g):
        g["connectors"]["claims"]["tools"]["send_summary"]["recipient_arg"] = "to"
        g["connectors"]["claims"]["tools"]["get_claim"]["resource"] = "case:{claim}"
        g["data_access"][0]["datasets"].append("payroll")
        g["tool_access"].append({"name": "nobody", "tools": ["claims/get_claim"]})
        g["mandates"]["mdt-nightly-quality"]["scope"]["tools"] = ["claims/send_summary"]

    message = broken(gov, change)
    assert "send_summary.recipient_arg: 'to' is not an argument" in message
    assert "get_claim.resource: placeholder {claim} is not an argument" in message
    assert "unknown dataset 'payroll'" in message
    assert "tool_access.nobody: needs at least one of users, deployments or groups" in message
    assert "'claims/send_summary' is not permitted by purpose 'quality-sampling'" in message


def test_load_governance_rejects_bad_yaml(tmp_path):
    path = tmp_path / "governance.yaml"
    path.write_text("tenant: [unclosed\n")
    with pytest.raises(GovernanceError, match="not valid YAML"):
        load_governance(path)
    path.write_text("- just\n- a list\n")
    with pytest.raises(GovernanceError, match="must be a mapping"):
        load_governance(path)


# --- plan output -----------------------------------------------------------------------


def test_diff_from_nothing(bundle):
    lines = diff_bundles(None, bundle)
    assert "+ purpose claim-review@3" in lines
    assert "+ tool claims/export_case" in lines
    assert "+ policy tools:deny-claims-payout-and-export" in lines
    assert "+ mandate mdt-nightly-quality" in lines


def test_diff_same_content_is_empty(gov, bundle):
    assert diff_bundles(bundle, compile_bundle(gov, version="v2")) == []


def test_diff_changes(gov, bundle):
    gov = copy.deepcopy(gov)
    gov["purposes"]["claim-review"]["masks"]["claims"]["claimant_email"] = "partial"
    del gov["connectors"]["claims"]["tools"]["export_case"]
    for rule in gov["tool_access"]:
        rule["tools"] = [t for t in rule["tools"] if t != "claims/export_case"]
    gov["tool_access"] = [r for r in gov["tool_access"] if r["tools"]]
    gov["purposes"]["new-thing"] = {
        "version": 1,
        "trusted_issuers": ["claims-system"],
        "tools": ["claims/get_claim"],
        "destinations": ["agent"],
    }
    gov["grant_defaults"]["ttl_seconds"] = 600
    lines = diff_bundles(bundle, compile_bundle(gov, version="v2"))
    assert "~ purpose claim-review: masks.claims.claimant_email redact -> partial" in lines
    assert "+ purpose new-thing@1" in lines
    assert "- tool claims/export_case" in lines
    assert "~ grant_defaults: ttl_seconds 3600 -> 600" in lines
    assert any(line.startswith("~ policy tools:deny-claims-payout-and-export: resources.tool") for line in lines)


@pytest.fixture
def behavior_gov(gov: dict) -> dict:
    """The reviewed sparse behavior example from CONTRACTS.md §9.2."""
    document = copy.deepcopy(gov)
    document["behavior"] = {
        "defaults": {
            "calls_per_minute": 30,
            "denials_per_minute": 5,
            "calls_per_workflow": 500,
            "distinct_resources_per_workflow": 25,
            "reads_per_operation": 3,
            "children_per_workflow": 20,
            "escalate_mandate_after": 3,
        },
        "purposes": {"quality-sampling": {"distinct_resources_per_workflow": 3}},
        "tools": {"claims/send_summary": {"tool_calls_per_hour": 5}},
        "mandates": {"mdt-nightly-quality": {"calls_per_day": 100, "active_hours_utc": [2, 4]}},
        "deviation": {"flag_ratio": 1.5, "deny_ratio": 3.0, "min_samples": 50},
        "baselines": {},
    }
    return document


def test_compile_governed_behavior(behavior_gov: dict, bundle: PolicyBundle) -> None:
    reviewed = compile_bundle(behavior_gov, version="v2")
    assert reviewed.behavior is not None
    assert reviewed.behavior.purposes["quality-sampling"].model_dump(exclude_none=True) == {
        "distinct_resources_per_workflow": 3,
    }
    assert reviewed.behavior.tools["claims/send_summary"].tool_calls_per_hour == 5
    assert reviewed.behavior.mandates["mdt-nightly-quality"].active_hours_utc == (2, 4)
    assert reviewed.content_digest() != bundle.content_digest()
    assert "behavior" not in bundle.model_dump()
    assert reviewed.policies == bundle.policies
    assert PolicyBundle.model_validate_json(reviewed.model_dump_json()) == reviewed

    original_digest = reviewed.content_digest()
    behavior_gov["behavior"]["defaults"]["calls_per_minute"] = 15
    assert compile_bundle(behavior_gov, version="v2").content_digest() != original_digest


def test_behavior_configuration_diff_shows_removed_overrides(behavior_gov: dict, bundle: PolicyBundle) -> None:
    policy = behavior_gov["behavior"]
    policy["baselines"]["claim-review@3"] = {
        "sample_count": 50,
        "window_start": 1.0,
        "window_end": 2.0,
        "p99": {"calls_per_minute": 4.0},
    }
    old = compile_bundle(behavior_gov, version="v2")
    assert "+ behavior configuration" in diff_bundles(bundle, old)
    assert "- behavior configuration (restores built-in defaults)" in diff_bundles(old, bundle)

    del policy["purposes"]["quality-sampling"]["distinct_resources_per_workflow"]
    del policy["tools"]["claims/send_summary"]
    policy["defaults"]["denials_per_minute"] = 4
    policy["defaults"]["escalate_mandate_after"] = 2
    policy["mandates"]["mdt-nightly-quality"]["active_hours_utc"] = [22, 2]
    policy["deviation"]["deny_floors"] = {"calls_per_minute": 5}
    policy["baselines"]["claim-review@3"]["p99"]["calls_per_minute"] = 5.0
    lines = diff_bundles(old, compile_bundle(behavior_gov, version="v3"))
    assert "~ behavior.purposes.quality-sampling.distinct_resources_per_workflow removed (was 3)" in lines
    assert "~ behavior.tools.claims/send_summary removed (was {'tool_calls_per_hour': 5})" in lines
    assert "~ behavior.defaults.denials_per_minute 5 -> 4" in lines
    assert "~ behavior.defaults.escalate_mandate_after 3 -> 2" in lines
    assert "~ behavior.mandates.mdt-nightly-quality.active_hours_utc [2, 4] -> [22, 2]" in lines
    assert "~ behavior.deviation.deny_floors.calls_per_minute added 5" in lines
    assert "~ behavior.baselines.claim-review@3.p99.calls_per_minute 4.0 -> 5.0" in lines


def test_invalid_behavior_references_report_their_paths(behavior_gov: dict) -> None:
    behavior = behavior_gov["behavior"]
    baseline = {"sample_count": 50, "window_start": 1, "window_end": 2, "p99": {}}
    behavior["purposes"]["missing"] = {}
    behavior["tools"]["claims/*"] = {}
    behavior["mandates"]["mdt-missing"] = {}
    behavior["baselines"] = {"missing@2": baseline, "claim-review@0": baseline, "claim-review": baseline}

    with pytest.raises(GovernanceError) as error:
        compile_bundle(behavior_gov)
    assert error.value.problems == [
        "behavior.purposes.missing: unknown purpose 'missing'",
        "behavior.tools.claims/*: unknown tool 'claims/*'",
        "behavior.mandates.mdt-missing: unknown mandate 'mdt-missing'",
        "behavior.baselines.claim-review: baseline key must be '<purpose>@<positive version>'",
        "behavior.baselines.claim-review@0: baseline key must be '<purpose>@<positive version>'",
        "behavior.baselines.missing@2: unknown purpose 'missing'",
    ]


def test_invalid_behavior_schema_reports_dotted_paths(tmp_path: Path, behavior_gov: dict) -> None:
    behavior = behavior_gov["behavior"]
    behavior["defaults"]["calls_per_minute"] = True
    behavior["tools"]["claims/send_summary"]["unknown"] = 2
    behavior["mandates"]["mdt-nightly-quality"]["active_hours_utc"] = [2, 2]
    behavior["deviation"]["deny_ratio"] = 1.0
    path = tmp_path / "governance.yaml"
    path.write_text(yaml.safe_dump(behavior_gov))

    with pytest.raises(GovernanceError) as error:
        load_governance(path)
    assert [problem.partition(":")[0] for problem in error.value.problems] == [
        "behavior.defaults.calls_per_minute",
        "behavior.tools.claims/send_summary.unknown",
        "behavior.mandates.mdt-nightly-quality.active_hours_utc",
        "behavior.deviation.deny_ratio",
    ]
    assert "start and end hours must differ" in str(error.value)
