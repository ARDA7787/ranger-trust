"""A wired-up gateway for tests: fake control + real replica + evidence log + mocked upstream."""

import json
import threading

import httpx
from fastapi.testclient import TestClient

from warpy.core.tokens import generate_private_key_pem
from warpy.enforce.auth import JwksCache
from warpy.enforce.evidence_log import EvidenceLog
from warpy.enforce.gateway import GatewaySettings, create_gateway_app
from warpy.enforce.replica import Replica

from tests.enforce.fake_control import FakeControl
from tests.enforce.fake_ranger import fixture_ranger
from tests.enforce.fixtures import grant_token, seed

BOUNDARY = "gateway-1"


class World:
    def __init__(self, tmp_path, *, mode: str = "enforce", with_bundle: bool = True, lease_seconds: float = 10.0,
                 sync: bool = True, upstream_timeout: float = 30.0) -> None:
        self.control = FakeControl()
        self.key = generate_private_key_pem()
        self.control.register_boundary(BOUNDARY, self.key)
        seed(self.control, with_bundle=with_bundle)
        self.upstream_calls: list[httpx.Request] = []
        self.upstream_handler = self.default_upstream
        self.replica = Replica("http://testserver", BOUNDARY, self.key, lease_seconds=lease_seconds, client=self.control_client())
        if sync:
            self.replica.sync_once()
        self.log = EvidenceLog(tmp_path / "gateway.db")
        self.settings = GatewaySettings(
            boundary_id=BOUNDARY,
            control_url="http://testserver",
            key_pem=self.key,
            upstreams={"claims": "http://claims-mcp"},
            mode=mode,
            log_path=str(tmp_path / "unused.db"),
            upstream_timeout=upstream_timeout,
        )
        self.ranger = fixture_ranger()
        self.app = create_gateway_app(
            self.settings,
            replica=self.replica,
            engine=self.ranger,
            evidence_log=self.log,
            grant_jwks=JwksCache("http://testserver/.well-known/jwks.json", client=self.control_client()),
            upstream_client=httpx.Client(transport=httpx.MockTransport(self._upstream)),
            control_client=self.control_client(),
        )
        self.client = TestClient(self.app)

    def control_client(self) -> TestClient:
        return TestClient(self.control.app())

    def sync(self) -> None:
        self.replica.sync_once()

    def token(self, grant_id: str, **kwargs) -> str:
        return grant_token(self.control, grant_id, **kwargs)

    def rpc(self, method: str, params: dict | None = None, token: str | None = None, server: str = "claims") -> dict:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        response = self.client.post(f"/mcp/{server}", json=body, headers=headers)
        assert response.status_code == 200
        return response.json()

    def call(self, grant_id: str | None, tool: str, arguments: dict, *, token: str | None = None, operation_id: str | None = None) -> dict:
        params: dict = {"name": tool, "arguments": arguments}
        if operation_id:
            params["_meta"] = {"warpy/operation_id": operation_id}
        return self.rpc("tools/call", params, token=token or (self.token(grant_id) if grant_id else None))

    def statuses(self, operation_id: str) -> list[str]:
        return [o.status for o in self.log.outcomes_for_operation(operation_id)]

    # ----- the fake upstream tool server ---------------------------------------

    def _upstream(self, request: httpx.Request) -> httpx.Response:
        self.upstream_calls.append(request)
        return self.upstream_handler(request)

    @staticmethod
    def default_upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        result = {"content": [{"type": "text", "text": f"called {body['params']['name']}"}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})


def run_in_thread(fn) -> tuple[threading.Thread, list]:
    """Run ``fn()`` in a thread; its return value lands in the returned list."""
    box: list = []
    thread = threading.Thread(target=lambda: box.append(fn()), daemon=True)
    thread.start()
    return thread, box
