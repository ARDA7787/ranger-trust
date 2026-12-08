"""Start the reference apps around explicitly configured Ranger, Trino and PostgreSQL.

Register the authority and publish the seed bundle before any protected boundary
starts. Local application files and the control database belong to that run.
"""

import os
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import uvicorn

from warpy.control.app import create_app as create_control_app
from warpy.control.settings import ControlSettings, dev_operator_tokens
from warpy.enforce.gateway import GatewaySettings, create_gateway_app
from warpy.ranger.compiler import compile_bundle, load_governance
from warpy.reference.claims import business, data_service, mcp_server
from warpy.reference.claims.publish import RangerServices, postgres_url, publish_bundle, wait_until
from warpy.reference.claims.seed import DATA_BOUNDARY, GATEWAY_BOUNDARY, Keys, seed_claims_db, seed_control, seed_trino_claims
from warpy.reference.claims.trino_reader import TrinoReader

GOVERNANCE_PATH = Path(__file__).parent / "reference" / "claims" / "governance.yaml"
DEFAULT_PORTS = {"control": 8700, "gateway": 8701, "mcp": 8702, "data": 8703, "business": 8704}
TOKENS = {
    "author": "dev-author",
    "approver": "dev-approver",
    "responder": "dev-responder",
    "viewer": "dev-viewer",
    "claims_system": "dev-claims-system",
}


def bind_sockets(ports: dict[str, int] | None = None) -> dict[str, socket.socket]:
    """Bind every component's socket before anything starts (``ports=None``: any free ports).

    Why: choosing a free port and binding it later races with the outbound
    connections the stack opens in between, which can take that same port.
    """
    sockets: dict[str, socket.socket] = {}
    try:
        for name in DEFAULT_PORTS:
            sock = sockets[name] = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # allow a quick restart
            sock.bind(("127.0.0.1", ports[name] if ports else 0))
    except BaseException:
        for sock in sockets.values():
            sock.close()
        raise
    return sockets


class _Server:
    """One uvicorn server running in a daemon thread on an already bound socket."""

    def __init__(self, name: str, app, sock: socket.socket) -> None:
        self.name = name
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [sock]}, name=f"warpy-{name}", daemon=True)

    def start(self) -> None:
        self.thread.start()
        wait_until(lambda: self.server.started, timeout=15, what=f"{self.name} to start")

    def stop(self) -> None:
        self.server.should_exit = True
        if self.thread.ident is not None:
            self.thread.join(timeout=10)


@dataclass
class Stack:
    """A running reference stack: URLs, operator tokens, dev keys, and ``stop()``."""

    base_dir: Path
    urls: dict[str, str]
    tokens: dict[str, str]
    keys: Keys
    shared_api_key: str  # the legacy claims API key (retired at cutover)
    bundle_version: str
    trino: TrinoReader
    servers: list[_Server] = field(default_factory=list)
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=10.0))

    def deployment_key(self, deployment_id: str) -> str:
        return self.keys.deployments[deployment_id]

    def operator(self, role: str) -> dict[str, str]:
        """Authorization header for an operator role (author, approver, responder, viewer)."""
        return {"Authorization": f"Bearer {self.tokens[role]}"}

    def wait_synced(self, timeout: float = 10.0) -> float:
        """Wait until the gateway and the data boundary have applied everything control committed.

        Returns the seconds it took. Use after any authority change (a new grant, a
        revocation, an approval) before relying on it at a boundary.
        """
        started = time.monotonic()
        head = self.http.get(f"{self.urls['control']}/healthz").json()["head_seq"]

        def synced() -> bool:
            for name in ("gateway", "data"):
                health = self.http.get(f"{self.urls[name]}/healthz").json()
                if not health["fresh"] or health["seq"] < head:
                    return False
            return True

        wait_until(synced, timeout=timeout, what=f"boundaries to reach seq {head}")
        return time.monotonic() - started

    def stop(self) -> None:
        for server in reversed(self.servers):
            server.stop()
        self.servers.clear()
        self.trino.close()
        self.http.close()


def start_stack(base_dir: str | Path, ports: dict[str, int] | None = None) -> Stack:
    """Start and seed the five apps using a fresh local directory and control database."""
    base = Path(base_dir)
    if base.exists() and any(base.iterdir()):
        raise ValueError(f"use an empty directory for the reference stack: {base}")
    services = RangerServices.from_environment()
    claims_url = postgres_url("WARPY_CLAIMS_DATABASE_URL")
    keys = Keys.generate()
    claims_db = str(base / "claims.db")
    stack = Stack(
        base_dir=base, urls={}, tokens=dict(TOKENS), keys=keys,
        shared_api_key=secrets.token_urlsafe(24), bundle_version="", trino=services.trino_reader(),
    )
    sockets: dict[str, socket.socket] = {}
    try:
        sockets = bind_sockets(ports)
        urls = stack.urls
        urls.update({name: f"http://127.0.0.1:{sock.getsockname()[1]}" for name, sock in sockets.items()})
        control_settings = ControlSettings(
            database_url=services.database_url, operator_tokens=dev_operator_tokens(),
            ranger_pdp_url=services.pdp_url, ranger_pdp_bearer_token=services.pdp_bearer_token,
        )
        _start(stack, "control", create_control_app(control_settings), sockets)
        health = stack.http.get(f"{urls['control']}/healthz")
        health.raise_for_status()
        if health.json()["head_seq"] != 0:
            raise ValueError("use a fresh PostgreSQL control database in WARPY_DATABASE_URL")
        base.mkdir(parents=True, exist_ok=True)
        seed_claims_db(claims_db)
        seed_trino_claims(claims_url)
        stack.trino.initialize()
        seed_control(urls["control"], TOKENS["responder"], keys, gateway_url=urls["gateway"],
                     data_service_url=urls["data"], http=stack.http)
        stack.bundle_version = _apply_bundle(stack)

        gateway_settings = GatewaySettings(
            boundary_id=GATEWAY_BOUNDARY, control_url=urls["control"], key_pem=keys.boundaries[GATEWAY_BOUNDARY],
            upstreams={"claims": urls["mcp"]}, log_path=str(base / "gateway-1.log.db"),
            ranger_pdp_url=services.pdp_url, ranger_pdp_bearer_token=services.pdp_bearer_token,
        )
        _start(stack, "gateway", create_gateway_app(gateway_settings), sockets)
        _start(stack, "mcp", mcp_server.create_app(urls["data"], f"{urls['control']}/v1/boundaries/jwks", claims_db), sockets)
        data_settings = data_service.DataServiceSettings(
            boundary_id=DATA_BOUNDARY, control_url=urls["control"], key_pem=keys.boundaries[DATA_BOUNDARY],
            db_path=claims_db, shared_api_key=stack.shared_api_key, log_path=str(base / "claims-data-1.log.db"),
            legacy_enabled=True, admin_tokens=[TOKENS["responder"]],
            ranger_pdp_url=services.pdp_url, ranger_pdp_bearer_token=services.pdp_bearer_token,
        )
        _start(stack, "data", data_service.create_app(data_settings, reader=stack.trino), sockets)
        keycloak_issuer = os.environ.get("WARPY_KEYCLOAK_ISSUER") or None
        business_app = business.create_app(
            keys.claims_system, claims_db, urls["control"], TOKENS["claims_system"],
            keycloak_issuer=keycloak_issuer,
            keycloak_client_id=os.environ.get("WARPY_KEYCLOAK_CLIENT_ID", "claims-system"),
            keycloak_subjects=business.KEYCLOAK_SUBJECTS,
            allow_demo_identity=keycloak_issuer is None,
        )
        _start(stack, "business", business_app, sockets)
        stack.wait_synced(timeout=20)
    except BaseException:
        stack.stop()
        for sock in sockets.values():  # those whose server never started
            sock.close()
        raise
    return stack


def _start(stack: Stack, name: str, app, sockets: dict[str, socket.socket]) -> None:
    server = _Server(name, app, sockets[name])
    stack.servers.append(server)
    server.start()


def _apply_bundle(stack: Stack) -> str:
    """Propose as the seed author and run the operator publication flow as the approver."""
    bundle = compile_bundle(load_governance(GOVERNANCE_PATH))
    control = stack.urls["control"]
    proposed = stack.http.post(f"{control}/v1/policy-bundles", json={"bundle": bundle.model_dump(mode="json")},
                               headers=stack.operator("author"))
    proposed.raise_for_status()
    activated = publish_bundle(control, stack.tokens["approver"], bundle, mode="approve")
    return activated["version"]
