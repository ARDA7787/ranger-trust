"""End-to-end: start the whole local stack and run the narrated reference scenario.

Skips itself until warpy.control, warpy.enforce and warpy.ranger are all on the
branch (they are built in parallel and merged by the lead).
"""

import httpx
import pytest

pytest.importorskip("warpy.control.app")
pytest.importorskip("warpy.enforce.gateway")
pytest.importorskip("warpy.ranger.compiler")

from warpy.reference.claims.demo import run_demo  # noqa: E402
from warpy.stack import start_stack  # noqa: E402

pytestmark = pytest.mark.acceptance


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    running = start_stack(tmp_path_factory.mktemp("warpy"))
    yield running
    running.stop()


@pytest.fixture(scope="module")
def outcomes(stack) -> dict:
    lines: list[str] = []
    steps = run_demo(stack, out=lines.append)
    print("\n".join(lines))
    return {step.key: (step.allowed, step.reason) for step in steps}


def test_business_system_only_vouches_for_assigned_cases(outcomes) -> None:
    assert outcomes["setup.dev_task_c184"] == (False, "not_assigned")


def test_review_with_delegation_works_and_scope_holds(outcomes) -> None:
    assert outcomes["maya.review"] == (True, "")
    assert outcomes["specialist.get_claim"][0] is False
    assert outcomes["dev.c184"] == (False, "out_of_scope")


def test_two_purposes_two_masks(outcomes) -> None:
    assert outcomes["mask.claim_review"][0] and outcomes["mask.quality"][0]


def test_high_risk_needs_an_approval(outcomes) -> None:
    assert outcomes["approval.first"] == (False, "approval_required")
    assert outcomes["approval.retry"] == (True, "")


def test_withdrawal_stops_only_mayas_work(outcomes) -> None:
    assert outcomes["withdraw.fresh"] == (False, "grant_inactive")
    assert outcomes["withdraw.queued"] == (False, "grant_inactive")
    assert outcomes["withdraw.specialist"] == (False, "grant_inactive")
    assert outcomes["withdraw.dev"] == (True, "")
    assert outcomes["withdraw.nightly"] == (True, "")


def test_suspending_the_deployment_stops_its_runs(outcomes) -> None:
    assert outcomes["suspend.dev"] == (False, "grant_inactive")
    assert outcomes["suspend.new_run"][0] is False
    assert outcomes["suspend.nightly"] == (True, "")


def test_quality_view_is_deidentified(stack, outcomes) -> None:
    # The nightly mandate still runs after the scenario; read through it once more.
    from warpy.sdk import GovernedRun

    run = GovernedRun.start_mandate(stack.urls["control"], stack.urls["gateway"], "acme", "dep-nightly-report",
                                    stack.deployment_key("dep-nightly-report"), "mdt-nightly-quality")
    stack.wait_synced()
    claim = run.call_tool("claims/get_claim", {"case_id": "C-184"})["structuredContent"]["claim"]
    assert claim["claimant_name"] == "***" and claim["policy_number"] == "***"


def test_legacy_route_until_cutover(stack, outcomes) -> None:
    url = f"{stack.urls['data']}/legacy/claims/C-184"
    assert httpx.get(url, headers={"X-Claims-Api-Key": stack.shared_api_key}).status_code == 200
    cutover = httpx.post(f"{stack.urls['data']}/admin/cutover", headers=stack.operator("responder"))
    assert cutover.status_code == 200
    assert httpx.get(url, headers={"X-Claims-Api-Key": stack.shared_api_key}).status_code == 401
