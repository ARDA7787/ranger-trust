"""Check anomaly inspection against the Phase 0 response and query contract."""

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from tests.control.helpers import Harness
from warpy.cli import client as cli_client
from warpy.cli.main import app

ANOMALY = {
    "anomaly_id": "anm_1",
    "decision_id": "rec_35",
    "boundary_id": "gateway-1",
    "detected_at": 1764800000.412,
    "committed_at": 1764800000.455,
    "tenant": "globex",
    "run_id": "run_1",
    "grant_id": "grt_1",
    "workflow_id": "grt_1",
    "mandate_id": None,
    "policy_version": "v1",
    "rule": "denials_per_minute",
    "action": "contain",
    "observed": 5.0,
    "threshold": 5.0,
    "detail": "5 qualifying denials in 60s (last: calls_per_minute)",
    "action_taken": "run_suspended",
    "revocation_id": None,
}


def test_anomalies_empty(fake, run_cli) -> None:
    fake.respond("GET", "/v1/anomalies", [])
    result = run_cli("anomalies")
    assert result.exit_code == 0
    assert "No behavior anomalies for tenant acme" in result.stdout
    request = fake.last("GET", "/v1/anomalies")
    assert request.query == {"tenant": "acme"}
    assert request.headers["authorization"] == "Bearer dev-viewer"
    assert json.loads(run_cli("--json", "anomalies").stdout) == []


def test_anomalies_filters_by_tenant_and_run_and_preserves_json(fake, run_cli) -> None:
    rows = [ANOMALY, (ANOMALY | {"anomaly_id": "anm_2", "action_taken": "none"})]
    fake.respond("GET", "/v1/anomalies", rows)
    result = run_cli("--tenant", "globex", "--json", "anomalies", "--run", "run_1")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == rows
    assert fake.last("GET", "/v1/anomalies").query == {"tenant": "globex", "run_id": "run_1"}
    table = run_cli("--tenant", "globex", "anomalies", "--run", "run_1")
    assert table.exit_code == 0, table.output
    assert "anm_1" in table.stdout and "denials_per_minute" in table.stdout and "run_suspended" in table.stdout


def test_anomalies_reports_server_failure(fake, run_cli) -> None:
    fake.respond("GET", "/v1/anomalies", {"detail": "temporarily unavailable"}, status=503)
    result = run_cli("anomalies")
    assert result.exit_code == 1
    assert "temporarily unavailable" in result.stderr


def test_anomalies_queries_the_real_control_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    control = Harness(tmp_path).seed()
    try:
        grant = control.task_grant()
        report = {
            "anomaly_id": "anm_cli", "decision_id": "rec_cli", "boundary_id": "gateway-1",
            "detected_at": time.time(), "tenant": "acme", "run_id": grant["run_id"],
            "grant_id": grant["grant_id"], "workflow_id": grant["grant_id"],
            "policy_version": "v1", "rule": "calls_per_minute", "action": "flag",
            "observed": 7, "threshold": 6,
        }
        posted = control.client.post("/v1/anomalies", json=report, headers=control.boundary_headers())
        assert posted.status_code == 200, posted.text
        assert posted.json()["action_taken"] == "flagged"

        monkeypatch.setattr(cli_client, "new_http_client", lambda url: TestClient(control.app, base_url=url))
        runner = CliRunner()
        options = ["--control-url", "http://testserver", "--token", "dev-viewer", "--json"]
        result = runner.invoke(app, [*options, "--tenant", "acme", "anomalies", "--run", grant["run_id"]])
        assert result.exit_code == 0, result.output
        record, = json.loads(result.stdout)
        assert record["anomaly_id"] == "anm_cli" and record["action_taken"] == "flagged"
        isolated = runner.invoke(app, [*options, "--tenant", "globex", "anomalies", "--run", grant["run_id"]])
        assert isolated.exit_code == 0, isolated.output
        assert json.loads(isolated.stdout) == []
    finally:
        control.app.state.store.close()
