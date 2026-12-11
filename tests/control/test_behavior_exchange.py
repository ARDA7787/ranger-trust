"""Exercise schedules, cumulative child caps, and denial attribution through OAuth."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier

import httpx
import pytest
from httpx import Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from tests.control.conftest import ControlClock
from tests.control.helpers import Harness, acme_bundle, assert_oauth_error
from warpy.control import db
from warpy.core.bundle import AccessRequest, AccessResult, PolicyBundle, PolicyOrigin
from warpy.core.scope import Scope
from warpy.core.tokens import TOKEN_TYPE_GRANT
from warpy.ranger.pdp import RangerPdpClient

MANDATE_ID = "mdt-nightly-quality"


def activate_behavior(control: Harness, **behavior: dict) -> None:
    control.activate({**acme_bundle(version="v2"), "behavior": behavior})


def test_mandate_exchange_intersects_utc_schedules_across_midnight(
    control: Harness, control_clock: ControlClock,
) -> None:
    activate_behavior(
        control,
        purposes={"quality-sampling": {"active_hours_utc": [23, 3]}},
        mandates={MANDATE_ID: {"active_hours_utc": [22, 2]}},
    )
    day = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    control_clock.now = day - 3600.001
    assert_oauth_error(control.mandate_grant(), "invalid_grant", "outside configured UTC active hours")
    assert control.get("/v1/runs", tenant="acme") == control.get("/v1/grants", tenant="acme") == []

    for moment in (day - 3600, day, day + 7199.999):
        control_clock.now = moment
        response = control.mandate_grant()
        assert response.status_code == 200, response.text
    control_clock.now = day + 7200
    assert_oauth_error(control.mandate_grant(), "invalid_grant", "outside configured UTC active hours")
    assert len(control.get("/v1/runs", tenant="acme")) == 3
    assert len(control.get("/v1/grants", tenant="acme")) == 3
    with control.app.state.store.read() as session:
        assert not session.scalars(select(db.ExchangeStrike)).all()


def test_purpose_schedule_keeps_task_and_child_exchanges_available(
    control: Harness, control_clock: ControlClock,
) -> None:
    now = datetime.fromtimestamp(control_clock.now, UTC)
    closed_until = (now.hour + 1) % 24
    activate_behavior(
        control, purposes={"claim-review": {"active_hours_utc": [closed_until, (closed_until + 1) % 24]}}
    )
    parent = control.task_grant()
    assert control.delegate(parent["access_token"]).status_code == 200


@pytest.mark.parametrize("state", ["expired", "revoked"])
def test_lifetime_child_cap_counts_inactive_grants(
    control: Harness, control_clock: ControlClock, state: str,
) -> None:
    activate_behavior(control, defaults={"children_per_workflow": 1})
    parent = control.task_grant()
    child = control.child_grant(parent["access_token"])
    if state == "revoked":
        control.post(f"/v1/grants/{child['grant_id']}/revoke", {"reason": "test lifetime count"})
    else:
        with control.app.state.store.write() as session:
            session.get_one(db.Grant, child["grant_id"]).expires_at = control_clock.now

    assert_oauth_error(control.delegate(parent["access_token"]), "invalid_grant", "children_per_workflow")
    assert len(control.get("/v1/grants", tenant="acme")) == 2
    assert len(control.get("/v1/runs", tenant="acme")) == 2


def test_lifetime_child_cap_counts_nested_grants(control: Harness) -> None:
    activate_behavior(control, defaults={"children_per_workflow": 2})
    parent = control.task_grant()
    child = control.child_grant(parent["access_token"])
    control.child_grant(child["access_token"], "dep-reader")
    assert_oauth_error(control.delegate(parent["access_token"]), "invalid_grant", "children_per_workflow")


def test_two_concurrent_child_exchanges_cannot_admit_over_the_cap(
    control: Harness, monkeypatch: pytest.MonkeyPatch,
) -> None:
    activate_behavior(control, defaults={"children_per_workflow": 1})
    parent = control.task_grant()
    rendezvous = Barrier(2)

    def authorize(bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        rendezvous.wait(timeout=5)
        return [AccessResult(allowed=True, origin="allowed", reason="fixture allow")]

    monkeypatch.setattr(control.app.state.ranger_client, "authorize", authorize)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(control.delegate, parent["access_token"]) for _ in range(2)]
        responses = sorted((future.result(timeout=10) for future in futures), key=lambda response: response.status_code)

    assert responses[0].status_code == 200
    assert_oauth_error(responses[1], "invalid_grant", "children_per_workflow")
    assert len(control.get("/v1/grants", tenant="acme")) == 2
    assert len(control.get("/v1/runs", tenant="acme")) == 2


@pytest.mark.parametrize(
    ("deployment", "error"),
    [("dep-nightly-report", "unauthorized_client"), ("dep-globex-bot", "invalid_grant")],
)
def test_child_refusals_suspend_authenticated_parent_once_without_replay_strikes(
    control: Harness, control_clock: ControlClock, deployment: str, error: str,
) -> None:
    activate_behavior(control, defaults={"denials_per_minute": 2})
    parent = control.task_grant()
    actor = control.actor_assertion(deployment)

    def request() -> Response:
        return control.exchange(parent["access_token"], TOKEN_TYPE_GRANT, deployment, actor_token=actor)

    assert_oauth_error(request(), error)
    assert_oauth_error(request(), "unauthorized_client", "replay")
    assert control.get("/v1/anomalies", tenant="acme") == []
    assert_oauth_error(control.delegate(parent["access_token"], deployment), error)
    records = control.get("/v1/anomalies", tenant="acme")
    assert len(records) == 1
    record = records[0]
    assert record["boundary_id"] == "control"
    assert record["anomaly_id"].startswith("anm_") and record["decision_id"].startswith("op_")
    assert record["grant_id"] == record["workflow_id"] == parent["grant_id"]
    assert record["run_id"] == parent["run_id"]
    assert record["action_taken"] == "run_suspended" and record["rule"] == "denials_per_minute"
    assert record["committed_at"] == record["detected_at"] == control_clock.now
    assert record["observed"] == record["threshold"] == 2
    assert_oauth_error(control.delegate(parent["access_token"]), "invalid_grant", "run")
    assert len(control.get("/v1/grants", tenant="acme")) == len(control.get("/v1/runs", tenant="acme")) == 1
    assert control.get("/v1/anomalies", tenant="globex") == []


def test_child_scope_strike_window_is_open_at_start(control: Harness, control_clock: ControlClock) -> None:
    activate_behavior(control, defaults={"denials_per_minute": 2})
    parent = control.task_grant()
    broader = Scope(tools=["claims/get_claim"], resources=["case:C-185"], recipients=["agent"])
    assert_oauth_error(control.delegate(parent["access_token"], scope=broader), "invalid_scope")
    control_clock.now += 60
    assert_oauth_error(control.delegate(parent["access_token"], scope=broader), "invalid_scope")
    assert control.get("/v1/anomalies", tenant="acme") == []
    assert_oauth_error(control.delegate(parent["access_token"], scope=broader), "invalid_scope")
    assert control.get("/v1/anomalies", tenant="acme")[0]["action_taken"] == "run_suspended"


@pytest.mark.parametrize(
    "origin", ["pdp_timeout", "pdp_unreachable", "pdp_invalid_reply", "pdp_stale_revision", "missing_identity", None],
)
def test_unverified_pdp_denials_add_zero_strikes(
    control: Harness, monkeypatch: pytest.MonkeyPatch, origin: PolicyOrigin | None,
) -> None:
    activate_behavior(control, defaults={"denials_per_minute": 1})
    parent = control.task_grant()

    def unavailable(bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        return [AccessResult(allowed=False, reason="PDP failure", origin=origin)]

    monkeypatch.setattr(control.app.state.ranger_client, "authorize", unavailable)
    assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client")
    assert control.get("/v1/anomalies", tenant="acme") == []
    assert control.get("/v1/runs", tenant="acme")[0]["status"] == "active"


def test_exchange_distinguishes_ranger_refusal_from_a_transport_timeout(
    control: Harness, monkeypatch: pytest.MonkeyPatch,
) -> None:
    activate_behavior(control, defaults={"denials_per_minute": 1})
    parent = control.task_grant()
    timed_out = True

    def reply(request: httpx.Request) -> httpx.Response:
        if timed_out:
            raise httpx.ReadTimeout("Ranger did not respond", request=request)
        payload = json.loads(request.content)
        assert payload["access"]["action"] == "delegate"
        return httpx.Response(200, json={
            "requestId": payload["requestId"], "decision": "DENY",
            "permissions": {"delegate": {"access": {
                "decision": "DENY", "policy": {"id": 11, "version": 1},
            }}},
        })

    with httpx.Client(transport=httpx.MockTransport(reply)) as http:
        monkeypatch.setattr(control.app.state, "ranger_client", RangerPdpClient("http://127.0.0.1", client=http))
        assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client")
        assert control.get("/v1/anomalies", tenant="acme") == []
        assert control.get("/v1/runs", tenant="acme")[0]["status"] == "active"

        timed_out = False
        assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client")
        recorded, = control.get("/v1/anomalies", tenant="acme")
        assert recorded["run_id"] == parent["run_id"]
        assert recorded["action_taken"] == "run_suspended"


def test_control_anomaly_escalates_mandate_using_the_same_run_counter(control: Harness) -> None:
    activate_behavior(
        control, mandates={MANDATE_ID: {"denials_per_minute": 1, "escalate_mandate_after": 2}}
    )
    first, second = [control.mandate_grant().json() for _ in range(2)]
    for parent in (first, second):
        assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client")

    records = control.get("/v1/anomalies", tenant="acme", mandate_id=MANDATE_ID)
    assert [record["action_taken"] for record in records] == ["run_suspended", "mandate_suspended"]
    assert [record["run_id"] for record in records] == [first["run_id"], second["run_id"]]
    assert_oauth_error(control.mandate_grant(), "invalid_grant", "suspended")


def test_failed_control_anomaly_rolls_back_actor_replay_reservation_and_suspension(control: Harness) -> None:
    activate_behavior(control, defaults={"denials_per_minute": 1})
    parent = control.task_grant()
    deployment = "dep-nightly-report"
    actor = control.actor_assertion(deployment)

    def request() -> Response:
        return control.exchange(parent["access_token"], TOKEN_TYPE_GRANT, deployment, actor_token=actor)

    with control.app.state.store.engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_report BEFORE INSERT ON anomaly_reports "
            "BEGIN SELECT RAISE(ABORT, 'control report write failed'); END"
        )
    with pytest.raises(IntegrityError, match="control report write failed"):
        request()

    with control.app.state.store.read() as session:
        assert not session.scalars(select(db.ExchangeStrike)).all()
    assert control.get("/v1/runs", tenant="acme")[0]["status"] == "active"
    with control.app.state.store.engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER fail_report")

    assert_oauth_error(request(), "unauthorized_client", "may not delegate")
    assert control.get("/v1/anomalies", tenant="acme")[0]["action_taken"] == "run_suspended"
