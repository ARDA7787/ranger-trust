"""Against a real Ranger Admin from deploy/compose (profile tools-only). Skipped when Ranger is not running.

    docker compose -f deploy/compose/docker-compose.yml --profile tools-only up -d
    uv run pytest tests/ranger -m docker
"""

import copy
import os
from pathlib import Path

import httpx
import pytest

from warpy.ranger.admin import RangerAdmin
from warpy.ranger.compiler import compile_bundle, load_governance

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
    assert adjusters["policyItems"][0]["conditions"] == [{"type": "purposes", "values": ["claim-review"]}]

    # Regrouping rules onto identical resources must not trip Ranger's uniqueness check.
    changed = copy.deepcopy(gov)
    changed["tool_access"] = [r for r in changed["tool_access"] if r["name"] != "nightly-deployment-tools"]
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
