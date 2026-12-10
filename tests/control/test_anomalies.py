"""Verify anomaly authentication, idempotency, filtering and authority transactions."""

from typing import Literal

import pytest
from httpx import Response
from sqlalchemy.exc import IntegrityError

from tests.control.conftest import ControlClock
from tests.control.helpers import Harness
from warpy.control import routes_anomalies
from warpy.core.behavior import AnomalyReport

MANDATE_ID = "mdt-nightly-quality"


@pytest.fixture
def report_clock(monkeypatch: pytest.MonkeyPatch, control_clock: ControlClock) -> ControlClock:
    monkeypatch.setattr(routes_anomalies, "time", control_clock)
    return control_clock


def report_for(
    grant: dict, anomaly_id: str, now: float, *,
    boundary_id: str = "gateway-1", tenant: str = "acme", action: Literal["flag", "contain"] = "contain",
) -> AnomalyReport:
    return AnomalyReport(
        anomaly_id=anomaly_id,
        decision_id=f"rec_{anomaly_id}",
        boundary_id=boundary_id,
        detected_at=now - 0.1,
        tenant=tenant,
        run_id=grant["run_id"],
        grant_id=grant["grant_id"],
        workflow_id=grant["grant_id"],
        policy_version="v1",
        rule="denials_per_minute" if action == "contain" else "calls_per_minute",
        action=action,
        observed=5,
        threshold=5,
    )


def submit(control: Harness, report: AnomalyReport, *, boundary_id: str | None = None) -> Response:
    return control.client.post(
        "/v1/anomalies", json=report.model_dump(mode="json"),
        headers=control.boundary_headers(boundary_id or report.boundary_id),
    )


def accept(control: Harness, report: AnomalyReport) -> dict:
    response = submit(control, report)
    assert response.status_code == 200, response.text
    return response.json()


def test_duplicate_reports_and_distinct_runs_escalate_once(
    control: Harness, report_clock: ControlClock,
) -> None:
    first, second, third = [control.mandate_grant().json() for _ in range(3)]
    report = report_for(first, "anm_first", report_clock.now)
    original = accept(control, report)
    assert original == {
        "anomaly_id": "anm_first", "accepted": True, "duplicate": False, "action_taken": "run_suspended",
        "run_status": "suspended", "mandate_status": "active", "revocation_id": None, "committed_at": report_clock.now,
    }
    replay = accept(control, report)
    assert replay == {**original, "duplicate": True}
    assert submit(control, report.model_copy(update={"observed": 6})).status_code == 409

    other_boundary = report_for(first, "anm_second_boundary", report_clock.now, boundary_id="claims-data-1")
    assert accept(control, other_boundary)["action_taken"] == "none"
    second_result = accept(control, report_for(second, "anm_second_run", report_clock.now))
    assert second_result["mandate_status"] == "active"
    third_result = accept(control, report_for(third, "anm_third_run", report_clock.now))
    assert third_result["action_taken"] == "mandate_suspended"
    assert third_result["mandate_status"] == "suspended"
    assert third_result["revocation_id"].startswith("rvk_")
    assert accept(control, report) == {**original, "duplicate": True}
    assert len(control.get("/v1/anomalies", tenant="acme", mandate_id=MANDATE_ID)) == 4

    withdrawn = control.get(f"/v1/revocations/{third_result['revocation_id']}")
    assert set(withdrawn["grant_ids"]) == {grant["grant_id"] for grant in (first, second, third)}

    control.post(f"/v1/mandates/{MANDATE_ID}/resume")
    fourth = control.mandate_grant().json()
    fourth_result = accept(control, report_for(fourth, "anm_after_resume", report_clock.now))
    assert fourth_result["mandate_status"] == "suspended"


def test_mandate_rolling_day_is_open_at_start(control: Harness, report_clock: ControlClock) -> None:
    first = control.mandate_grant().json()
    assert accept(control, report_for(first, "anm_first", report_clock.now))["mandate_status"] == "active"
    report_clock.now += 86400
    for label in ("next", "last"):
        grant = control.mandate_grant().json()
        outcome = accept(control, report_for(grant, f"anm_{label}", report_clock.now))
        assert outcome["mandate_status"] == "active"


def test_reports_require_authentic_sender_and_grant_relationship(
    control: Harness, report_clock: ControlClock,
) -> None:
    grant = control.task_grant()
    other = control.globex_grant()
    report = report_for(grant, "anm_first", report_clock.now)
    for changes in [
        {"boundary_id": "claims-data-1"},
        {"tenant": "globex"},
        {"tenant": "missing"},
        {"run_id": other["run_id"]},
        {"workflow_id": other["grant_id"]},
        {"grant_id": other["grant_id"]},
    ]:
        response = submit(control, report.model_copy(update=changes), boundary_id="gateway-1")
        assert response.status_code == 403, response.text
    assert control.client.post("/v1/anomalies", json=report.model_dump(mode="json")).status_code == 401
    assert control.get("/v1/anomalies", tenant="acme") == []
    assert control.get("/v1/runs", tenant="acme")[0]["status"] == "active"


def test_flag_reports_are_scoped_and_sorted_without_withdrawing_authority(
    control: Harness, report_clock: ControlClock,
) -> None:
    mandate_grant = control.mandate_grant().json()
    other = control.globex_grant()
    before = control.events()[-1]["seq"]
    for anomaly_id in ("anm_b", "anm_a"):
        result = accept(control, report_for(mandate_grant, anomaly_id, report_clock.now, action="flag"))
        assert result["action_taken"] == "flagged"
        assert result["run_status"] == result["mandate_status"] == "active"
    accept(control, report_for(other, "anm_other", report_clock.now, tenant="globex", action="flag"))

    assert control.events(since=before) == []
    assert control.client.get("/v1/anomalies", params={"tenant": "acme"}).status_code == 401
    control.get("/v1/anomalies", expect=422)
    records = control.get("/v1/anomalies", tenant="acme", run_id=mandate_grant["run_id"], action="flag")
    assert [row["anomaly_id"] for row in records] == ["anm_a", "anm_b"]
    assert all(row["mandate_id"] == MANDATE_ID and row["tenant"] == "acme" for row in records)
    assert control.get("/v1/anomalies", tenant="acme", limit=0) == records[:1]
    assert control.get("/v1/anomalies", tenant="globex", run_id=mandate_grant["run_id"]) == []
    assert [row["anomaly_id"] for row in control.get("/v1/anomalies", tenant="globex")] == ["anm_other"]
    assert control.get("/v1/anomalies", tenant="acme", action="contain") == []
    for index in range(2):
        grant = control.mandate_grant().json()
        result = accept(control, report_for(grant, f"anm_contain_{index}", report_clock.now))
        assert result["mandate_status"] == "active"


def test_anomaly_storage_failure_rolls_back_suspension_and_escalation(
    control: Harness, report_clock: ControlClock,
) -> None:
    first, second, third = [control.mandate_grant().json() for _ in range(3)]
    for grant in (first, second):
        accept(control, report_for(grant, f"anm_{grant['run_id']}", report_clock.now))
    before = control.events()[-1]["seq"]
    report = report_for(third, "anm_failure", report_clock.now)
    with control.app.state.store.engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_report BEFORE INSERT ON anomaly_reports "
            "BEGIN SELECT RAISE(ABORT, 'report write failed'); END"
        )

    with pytest.raises(IntegrityError, match="report write failed"):
        submit(control, report)

    assert control.get(f"/v1/grants/{third['grant_id']}")["status"] == "active"
    assert control.get("/v1/runs", tenant="acme")[-1]["status"] == "active"
    assert control.events(since=before) == []
    assert len(control.get("/v1/anomalies", tenant="acme")) == 2

    with control.app.state.store.engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER fail_report")
    assert accept(control, report)["action_taken"] == "mandate_suspended"
