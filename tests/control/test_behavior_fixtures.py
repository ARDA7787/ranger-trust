"""Characterize authority and serialized issuance used by behavior containment."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from httpx import Response

from tests.control.conftest import ControlClock
from tests.control.helpers import Harness, assert_oauth_error
from warpy.core.state import AuthorityState
from warpy.core.tokens import TOKEN_TYPE_TASK_ASSERTION


def test_suspending_ancestor_invalidates_child_authority_only(control: Harness) -> None:
    root = control.task_grant()
    child = control.child_grant(root["access_token"])
    other = control.globex_grant()
    before = control.events()[-1]["seq"]

    control.post(f"/v1/runs/{root['run_id']}/suspend")

    events = control.events(since=before)
    assert [event["type"] for event in events] == ["run.updated"]
    assert events[0]["data"]["run_id"] == root["run_id"]
    snapshot = control.client.get("/v1/snapshot", headers=control.boundary_headers())
    assert snapshot.status_code == 200
    state = AuthorityState.model_validate(snapshot.json()["state"])
    assert state.runs[child["run_id"]].status == "active"
    assert state.grants[child["grant_id"]].status == "active"
    assert state.chain_problems(child["grant_id"]) == [f"run {root['run_id']} is not active"]
    assert state.chain_problems(other["grant_id"]) == []


def test_concurrent_grant_creation_binds_existing_run_once(control: Harness, control_clock: ControlClock) -> None:
    deployment = "dep-claims-assistant"
    run_id = "run_concurrent"
    response = control.client.post(
        "/v1/runtime-events",
        json={"run_id": run_id, "type": "started"},
        headers={"Authorization": f"Bearer {control.actor_assertion(deployment)}"},
    )
    assert response.status_code == 200
    start = Barrier(2)

    def exchange() -> Response:
        start.wait(timeout=5)
        return control.exchange(
            control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, deployment, run_id=run_id
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(exchange) for _ in range(2)]
        outcomes = sorted((future.result(timeout=10) for future in futures), key=lambda result: result.status_code)

    success, failure = outcomes
    assert success.status_code == 200
    assert_oauth_error(failure, "invalid_request", "already holds a grant")
    assert success.json()["run_id"] == run_id
    grants = control.get("/v1/grants", tenant="acme")
    assert len(grants) == 1
    assert grants[0]["issued_at"] == control_clock.now
