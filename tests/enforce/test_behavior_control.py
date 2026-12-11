"""Exercise the declared-limit handoff with real gateway and control components."""

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from tests.control.helpers import Harness
from tests.enforce.fixtures import acme_bundle
from warpy.core.evidence import verify_chain
from warpy.enforce.auth import JwksCache, boundary_assertion
from warpy.enforce.evidence_log import EvidenceLog
from warpy.enforce.gateway import GatewaySettings, create_gateway_app
from warpy.enforce.replica import Replica
from warpy.ranger.pdp import RangerPdpClient


def test_shared_deployment_contains_only_the_over_budget_run(tmp_path: Path) -> None:
    control = Harness(tmp_path).seed(acme_bundle().model_dump(mode="json"))
    maya = control.task_grant()
    dev = control.task_grant(sub="dev", resources=["case:C-200"])
    boundary_id = "gateway-1"
    key = control.key(boundary_id)
    control_url = "http://testserver"
    replica = Replica(control_url, boundary_id, key, client=control.client, lease_seconds=30)
    replica.sync_once()
    log = EvidenceLog(tmp_path / "gateway.db")
    dispatches: list[str] = []

    def allow_policy(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(200, json={
            "requestId": payload["requestId"],
            "decision": "ALLOW",
            "permissions": {"invoke": {"access": {
                "decision": "ALLOW", "policy": {"id": 11, "version": 1},
            }}},
        })

    def dispatch(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        dispatches.append(payload["params"]["arguments"]["case_id"])
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": {"content": []}})

    with (
        httpx.Client(transport=httpx.MockTransport(allow_policy)) as policy_client,
        httpx.Client(transport=httpx.MockTransport(dispatch)) as upstream,
    ):
        app = create_gateway_app(
            GatewaySettings(
                boundary_id=boundary_id, key_pem=key, control_url=control_url, upstreams={"claims": "http://claims"},
            ),
            replica=replica,
            engine=RangerPdpClient("http://127.0.0.1", client=policy_client),
            evidence_log=log,
            grant_jwks=JwksCache(f"{control_url}/.well-known/jwks.json", client=control.client),
            upstream_client=upstream,
            control_client=control.client,
        )

        def call(gateway: TestClient, token: str, case_id: str) -> dict:
            response = gateway.post("/mcp/claims", headers={"Authorization": f"Bearer {token}"}, json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "get_claim", "arguments": {"case_id": case_id}},
            })
            assert response.status_code == 200
            return response.json()

        try:
            with TestClient(app) as gateway:
                for attempt in range(1, 36):
                    reply = call(gateway, maya["access_token"], "C-184")
                    if attempt <= 30:
                        assert "result" in reply, reply
                    else:
                        error = reply["error"]
                        assert error["code"] == -32003
                        assert error["data"]["reason"] == "behavior_limit"
                        assert error["data"]["rule"] == "calls_per_minute"
                        assert ("containment" in error["data"]) == (attempt == 35)
                    if attempt == 31:
                        assert "result" in call(gateway, dev["access_token"], "C-200")

                containment = reply["error"]["data"]["containment"]
                blocked = call(gateway, maya["access_token"], "C-184")["error"]["data"]
                assert blocked["rule"] == "local_containment"
                assert blocked["containment"] == containment
                records = log.records()
                assert verify_chain(records) == []
                trigger = next(
                    record for record in records if record.behavior and record.behavior.strike_added
                    and record.behavior.containment
                )
                assert trigger.behavior.denial_count == trigger.behavior.denial_limit == 5
                assert trigger.behavior.observed == 31

                acknowledged = log.report_anomalies_once(
                    control_url, lambda: boundary_assertion(boundary_id, key), control.client,
                )
                assert acknowledged == 1
                anomalies = control.get("/v1/anomalies", tenant="acme", run_id=containment["run_id"])
                assert len(anomalies) == 1
                anomaly = anomalies[0]
                assert anomaly["anomaly_id"] == containment["anomaly_id"]
                assert anomaly["decision_id"] == trigger.record_id
                assert anomaly["action_taken"] == "run_suspended"
                assert anomaly["observed"] == anomaly["threshold"] == 5
                replica.sync_once()
                denied = call(gateway, maya["access_token"], "C-184")["error"]["data"]
                assert denied["reason"] == "grant_inactive"
                assert "result" in call(gateway, dev["access_token"], "C-200")
                assert dispatches.count("C-184") == 30
                assert dispatches.count("C-200") == 2
        finally:
            log.close()
            control.app.state.store.close()
