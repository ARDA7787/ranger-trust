"""Exercise live Ranger Admin and, when configured, Ranger PDP.

    docker compose -f deploy/compose/docker-compose.yml --profile tools-only up -d
    uv run pytest tests/ranger -m docker
"""

import copy
import os
import time
from pathlib import Path

import httpx
import pytest

from warpy.core.bundle import AccessRequest
from warpy.ranger.admin import RangerAdmin
from warpy.ranger.compiler import compile_bundle, load_governance
from warpy.ranger.pdp import RangerPdpClient

PDP_URL = os.environ.get("WARPY_RANGER_PDP_URL")
RANGER_URL = os.environ.get("WARPY_RANGER_URL", "http://localhost:6080")
USERNAME = os.environ.get("WARPY_RANGER_USER", "admin")
PASSWORD = os.environ.get("WARPY_RANGER_PASSWORD", "rangerR0cks!")
REFERENCE = Path(__file__).parents[2] / "src/warpy/reference/claims/governance.yaml"

pytestmark = pytest.mark.docker


def ranger_ready() -> bool:
    try:
        response = httpx.get(f"{RANGER_URL}/service/public/v2/api/servicedef/name/trino", auth=(USERNAME, PASSWORD), timeout=3)
    except httpx.HTTPError:
        return False
    return response.status_code == 200


@pytest.fixture(scope="module")
def admin():
    if not ranger_ready():
        pytest.skip(f"Ranger Admin not reachable at {RANGER_URL}")
    client = RangerAdmin(RANGER_URL, USERNAME, PASSWORD)
    yield client
    client.close()


def test_register_apply_and_drift_on_real_ranger(admin):
    gov = load_governance(REFERENCE)
    gov["tenant"] = "dockertest"  # keep this test's policies apart from anything else in Ranger
    bundle = compile_bundle(gov, version="d1")
    admin.ensure_service_defs()
    admin.ensure_services()
    admin.apply(bundle)
    assert admin.drift(bundle) == []

    live = {p["name"]: p for p in admin.policies("agent-tools")}
    adjusters = live["warpy.dockertest.tools:adjusters-use-claims-tools"]
    assert "warpy-version-d1" in adjusters["policyLabels"]
    assert adjusters["resources"]["purpose"]["values"] == ["v-claim-review"]

    # Regrouping rules onto identical resources must not trip Ranger's uniqueness check.
    changed = copy.deepcopy(gov)
    reviewers = copy.deepcopy(changed["tool_access"][0])
    reviewers.update(name="pilot-reviewers", groups=["pilot-reviewers"])
    changed["tool_access"].append(reviewers)
    second = compile_bundle(changed, version="d2")
    summary = admin.apply(second)
    assert summary["deleted"] and summary["created"]
    assert admin.drift(second) == []


def test_trino_policies_on_real_ranger():
    if not ranger_ready():
        pytest.skip(f"Ranger Admin not reachable at {RANGER_URL}")
    admin = RangerAdmin(RANGER_URL, USERNAME, PASSWORD, trino_service="warpy_trino_test")
    gov = load_governance(REFERENCE)
    gov["tenant"] = "dockertest"
    bundle = compile_bundle(gov, version="t1")
    admin.apply(bundle)
    assert admin.drift(bundle) == []
    names = {p["name"]: p for p in admin.policies("warpy_trino_test")}
    assert names["warpy.dockertest.mask.claims.claimant_phone"]["policyType"] == 1
    assert names["warpy.dockertest.rows.claims"]["policyType"] == 2
    admin.close()


def test_pdp_enforces_purpose_for_shared_deployment() -> None:
    if PDP_URL is None:
        pytest.skip("set WARPY_RANGER_PDP_URL for live PDP conformance")
    gov = load_governance(REFERENCE)
    gov["tenant"] = "pdp_smoke"
    bundle = compile_bundle(gov)
    admin = RangerAdmin(RANGER_URL, USERNAME, PASSWORD)
    bearer_token = os.environ.get("WARPY_RANGER_PDP_TOKEN")
    pdp = RangerPdpClient(PDP_URL, bearer_token=bearer_token)
    try:
        admin.apply(bundle)
        bundle = bundle.model_copy(update={"ranger_policy_versions": admin.policy_versions(bundle)})
        deadline = time.monotonic() + 30
        while not pdp.ready(bundle):
            assert time.monotonic() < deadline, "Ranger did not activate the verified policy revision"
            time.sleep(0.25)

        tool = AccessRequest(
            service="agent-tools", access="invoke", user="maya", groups=["claims-adjusters"],
            resource={"tenant": bundle.tenant, "server": "claims", "tool": "get_claim"},
            context={"purpose": "claim-review", "deployment": "dep-claims-assistant"},
        )
        deployment = tool.model_copy(update={"user": "dep-claims-assistant", "groups": []})
        mandate = tool.model_copy(update={
            "user": "mdt-nightly-quality", "groups": ["claims-quality"],
            "context": {**tool.context, "purpose": "quality-sampling"},
        })
        missing_purpose = tool.model_copy(update={"context": {"deployment": "dep-claims-assistant"}})
        wrong_purpose = tool.model_copy(update={"context": {**tool.context, "purpose": "quality-sampling"}})
        export = tool.model_copy(update={"resource": {**tool.resource, "tool": "export_case"}})
        results = pdp.authorize(bundle, [tool, deployment, mandate, missing_purpose, wrong_purpose, export])
        assert [result.allowed for result in results] == [True, True, True, False, False, False], results
        assert [result.origin for result in results[:4]] == ["allowed", "allowed", "allowed", "missing_identity"]
        assert results[-1].origin == "policy_denied"
    finally:
        pdp.close()
        admin.close()
