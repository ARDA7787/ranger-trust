"""The gateway app starts its own replica and exporter on startup and stops them on shutdown."""

import httpx
from fastapi.testclient import TestClient

from warpy.core.tokens import generate_private_key_pem
from warpy.enforce.gateway import GatewaySettings, create_gateway_app

from tests.enforce.fake_control import FakeControl, ServerThread, wait_for
from tests.enforce.fake_ranger import fixture_ranger
from tests.enforce.fixtures import grant_token, seed
from tests.enforce.world import World


def test_app_owns_replica_and_exporter(tmp_path):
    control = FakeControl(heartbeat_seconds=0.05)
    key = generate_private_key_pem()
    control.register_boundary("gateway-1", key)
    seed(control)
    with ServerThread(control.app()) as server:
        settings = GatewaySettings(
            control_url=server.url, key_pem=key, upstreams={"claims": "http://claims-mcp"},
            log_path=str(tmp_path / "gateway-1.log.db"), lease_seconds=2.0,
        )
        app = create_gateway_app(
            settings,
            engine=fixture_ranger(),
            upstream_client=httpx.Client(transport=httpx.MockTransport(World.default_upstream)),
        )
        try:
            with TestClient(app) as client:
                assert wait_for(lambda: client.get("/healthz").json()["fresh"])
                body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_claim", "arguments": {"case_id": "C-184"}}}
                response = client.post("/mcp/claims", json=body, headers={"Authorization": f"Bearer {grant_token(control, 'g-maya')}"})
                op = response.json()["result"]["_meta"]["warpy/operation_id"]
                # The exporter ships the record and its outcomes; the ack thread reports progress.
                assert wait_for(lambda: any(r["operation_id"] == op for r in control.records.values()))
                assert wait_for(lambda: {o["status"] for o in control.outcomes.values() if o["operation_id"] == op} == {"dispatched", "confirmed"})
                assert wait_for(lambda: any(a["seq"] == control.head_seq for a in control.acks))
            replica = app.state.gateway.replica
            assert all(not t.is_alive() for t in replica._threads)
        finally:
            control.close()
