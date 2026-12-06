"""Compile the reference governance.yaml and check the bundle, policy decisions, validation and diffs."""

import copy
import re
from pathlib import Path

import pytest

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, AccessRequest, evaluate
from warpy.ranger.compiler import GovernanceError, compile_bundle, diff_bundles, load_governance

REFERENCE = Path(__file__).parents[2] / "src/warpy/reference/claims/governance.yaml"


@pytest.fixture(scope="module")
def gov() -> dict:
    return load_governance(REFERENCE)


@pytest.fixture(scope="module")
def bundle(gov):
    return compile_bundle(gov, version="v1")


def tool_request(user: str, tool: str, groups=(), **context) -> AccessRequest:
    server, name = tool.split("/")
    return AccessRequest(
        service=TOOLS_SERVICE,
        user=user,
        groups=list(groups),
        resource={"tenant": "acme", "server": server, "tool": name},
        access="invoke",
        context=context,
    )


def delegate_request(source: str, target: str) -> AccessRequest:
    return AccessRequest(
        service=TOOLS_SERVICE,
        user=source,
        resource={"tenant": "acme", "server": "*", "tool": "*"},
        access="delegate",
        context={"target_deployment": target},
    )


# --- bundle contents -------------------------------------------------------------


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
    assert bundle.mandates["mdt-nightly-quality"].scope.resources == ["case:*"]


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
    assert send.recipient_arg == "recipient"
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
        "tool": ["get_claim", "read_documents", "send_summary", "approve_payment"],
    }
    assert adjusters.groups == ["claims-adjusters"]
    assert adjusters.conditions == {"purpose": ["claim-review"]}
    assert by_id["tools:assistant-deployment-tools"].users == ["dep-claims-assistant"]
    assert by_id["tools:assistant-deployment-tools"].conditions == {}
    assert by_id["tools:nobody-exports-claim-files"].effect == "deny"
    data = by_id["data:claims-deployments-read"]
    assert data.service == DATA_SERVICE and data.access == ["select"]
    delegate = by_id["delegate:dep-claims-assistant-delegates"]
    assert delegate.access == ["delegate"]
    assert delegate.conditions == {"target_deployment": ["dep-doc-specialist"]}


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


# --- the reference decisions -------------------------------------------------------


def test_maya_may_invoke_get_claim_for_claim_review(bundle):
    result = evaluate(bundle.policies, tool_request("maya", "claims/get_claim", ["claims-adjusters"], purpose="claim-review"))
    assert result.allowed and result.policy_id == "tools:adjusters-use-claims-tools"


def test_maya_needs_the_purpose(bundle):
    assert not evaluate(bundle.policies, tool_request("maya", "claims/get_claim", ["claims-adjusters"])).allowed
    wrong = tool_request("maya", "claims/get_claim", ["claims-adjusters"], purpose="quality-sampling")
    assert not evaluate(bundle.policies, wrong).allowed


def test_doc_specialist_may_not_send_summary(bundle):
    assert evaluate(bundle.policies, tool_request("dep-doc-specialist", "claims/read_documents")).allowed
    assert not evaluate(bundle.policies, tool_request("dep-doc-specialist", "claims/send_summary")).allowed


@pytest.mark.parametrize(
    "user, groups",
    [("dep-claims-assistant", ["deployments"]), ("maya", ["claims-adjusters"]), ("sam", ["claims-quality"])],
)
def test_export_case_is_denied_for_everyone(bundle, user, groups):
    result = evaluate(bundle.policies, tool_request(user, "claims/export_case", groups, purpose="claim-review"))
    assert not result.allowed
    assert result.policy_id == "tools:nobody-exports-claim-files"


def test_delegation(bundle):
    assert evaluate(bundle.policies, delegate_request("dep-claims-assistant", "dep-doc-specialist")).allowed
    assert not evaluate(bundle.policies, delegate_request("dep-claims-assistant", "dep-nightly-report")).allowed
    assert not evaluate(bundle.policies, delegate_request("dep-doc-specialist", "dep-claims-assistant")).allowed


def test_mandate_subject_may_read_claims_for_quality_sampling(bundle):
    request = tool_request("mdt-nightly-quality", "claims/get_claim", ["claims-quality"], purpose="quality-sampling")
    assert evaluate(bundle.policies, request).allowed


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
    assert "+ policy tools:nobody-exports-claim-files" in lines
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
    assert "- policy tools:nobody-exports-claim-files" in lines
    assert "~ grant_defaults: ttl_seconds 3600 -> 600" in lines
    assert any(line.startswith("~ policy tools:assistant-deployment-tools: resources.tool") for line in lines)
