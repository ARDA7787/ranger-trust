"""Start the whole local reference stack in one process: ``start_stack(base_dir)``.

Why one process: ``warpy up``, the demo and the acceptance tests all need the
same five components wired the same way (CONTRACTS §1), and running each as a
uvicorn server in its own thread keeps that fast and dependency-free (no Docker).

    control   warpy-control (registry, grants, revocation, stream, evidence)
    gateway   tool gateway gateway-1 (MCP)
    mcp       claims MCP tool server
    data      claims data service, data boundary claims-data-1
    business  claims business system (task assertions)

Start-up order matters: control first, then the scenario is registered (tenants
before anything else, then boundaries so they can authenticate), then the
governance bundle is compiled, proposed by ``dev-author`` and approved by
``dev-approver`` (two different people), and only then do the boundaries start
and sync. ``start_stack`` returns once both boundaries hold a fresh lease.

Dev keys are generated in memory at every start, so state from an earlier start
(registered public keys, grants) is useless; ``fresh=True`` (the default) deletes
the old state files first.
"""

import secrets
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import uvicorn

from warpy.control.app import create_app as create_control_app
from warpy.control.settings import ControlSettings, dev_operator_tokens
from warpy.enforce.gateway import GatewaySettings, create_gateway_app
from warpy.ranger.compiler import compile_bundle, load_governance
from warpy.reference.claims import business, data_service, mcp_server
from warpy.reference.claims.seed import DATA_BOUNDARY, GATEWAY_BOUNDARY, Keys, seed_claims_db, seed_control

GOVERNANCE_PATH = Path(__file__).parent / "reference" / "claims" / "governance.yaml"
COMPONENTS = ["control", "gateway", "mcp", "data", "business"]
DEFAULT_PORTS = {"control": 8700, "gateway": 8701, "mcp": 8702, "data": 8703, "business": 8704}
STATE_FILES = ["control.db", "gateway-1.log.db", "claims-data-1.log.db", "claims-data-1.bindings.db", "claims.db"]
TOKENS = {
    "author": "dev-author",
    "approver": "dev-approver",
    "responder": "dev-responder",
    "viewer": "dev-viewer",
    "claims_system": "dev-claims-system",
}


def wait_until(fn: Callable[[], object], timeout: float = 10.0, interval: float = 0.05, what: str = "condition"):
    """Call ``fn`` until it returns something truthy; return that value.

    Exceptions from ``fn`` count as "not yet" (a server may still be starting);
    the last one is included in the TimeoutError so nothing is hidden.
    """
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while True:
        try:
            value = fn()
            if value:
                return value
        except Exception as exc:  # retried; reported on timeout
            last_error = exc
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out after {timeout}s waiting for {what}" + (f": {last_error}" if last_error else ""))
        time.sleep(interval)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _Server:
    """One uvicorn server running in a daemon thread."""

    def __init__(self, name: str, app, port: int) -> None:
        self.name = name
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, name=f"warpy-{name}", daemon=True)

    def start(self) -> None:
        self.thread.start()
        wait_until(lambda: self.server.started, timeout=15, what=f"{self.name} to start")

    def stop(self) -> None:
        self.server.should_exit = True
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
        self.http.close()


def start_stack(base_dir: str | Path, ports: dict[str, int] | None = None, fresh: bool = True) -> Stack:
    """Start control, gateway, claims MCP server, data service and business system; seed; sync.

    ``ports=None`` picks free ports (tests); ``warpy up`` passes ``DEFAULT_PORTS``.
    """
    base = Path(base_dir)
    base.mkdir(parents=True, exist_ok=True)
    if fresh:
        for name in STATE_FILES:
            for suffix in ("", "-wal", "-shm", "-journal"):
                (base / f"{name}{suffix}").unlink(missing_ok=True)
    ports = ports or {name: free_port() for name in COMPONENTS}
    urls = {name: f"http://127.0.0.1:{ports[name]}" for name in COMPONENTS}
    keys = Keys.generate()
    claims_db = str(base / "claims.db")
    seed_claims_db(claims_db)

    stack = Stack(base_dir=base, urls=urls, tokens=dict(TOKENS), keys=keys,
                  shared_api_key=secrets.token_urlsafe(24), bundle_version="")
    try:
        control_settings = ControlSettings(database_url=f"sqlite:///{base / 'control.db'}", operator_tokens=dev_operator_tokens())
        _start(stack, "control", create_control_app(control_settings), ports)
        seed_control(urls["control"], TOKENS["responder"], keys, gateway_url=urls["gateway"],
                     data_service_url=urls["data"], http=stack.http)
        stack.bundle_version = _apply_bundle(stack)

        gateway_settings = GatewaySettings(
            boundary_id=GATEWAY_BOUNDARY, control_url=urls["control"], key_pem=keys.boundaries[GATEWAY_BOUNDARY],
            upstreams={"claims": urls["mcp"]}, log_path=str(base / "gateway-1.log.db"),
        )
        _start(stack, "gateway", create_gateway_app(gateway_settings), ports)
        _start(stack, "mcp", mcp_server.create_app(urls["data"], f"{urls['control']}/v1/boundaries/jwks", claims_db), ports)
        data_settings = data_service.DataServiceSettings(
            boundary_id=DATA_BOUNDARY, control_url=urls["control"], key_pem=keys.boundaries[DATA_BOUNDARY],
            db_path=claims_db, shared_api_key=stack.shared_api_key, log_path=str(base / "claims-data-1.log.db"),
            bindings_path=str(base / "claims-data-1.bindings.db"),
        )
        _start(stack, "data", data_service.create_app(data_settings), ports)
        _start(stack, "business", business.create_app(keys.claims_system, claims_db, urls["control"], TOKENS["claims_system"]), ports)
        stack.wait_synced(timeout=20)
    except BaseException:
        stack.stop()
        raise
    return stack


def _start(stack: Stack, name: str, app, ports: dict[str, int]) -> None:
    server = _Server(name, app, ports[name])
    server.start()
    stack.servers.append(server)


def _apply_bundle(stack: Stack) -> str:
    """Compile governance.yaml, propose it as the author, approve it as a different approver."""
    bundle = compile_bundle(load_governance(GOVERNANCE_PATH))
    control = stack.urls["control"]
    proposed = stack.http.post(f"{control}/v1/policy-bundles", json={"bundle": bundle.model_dump(mode="json")},
                               headers=stack.operator("author"))
    proposed.raise_for_status()
    version = proposed.json()["version"]
    approved = stack.http.post(f"{control}/v1/policy-bundles/{bundle.tenant}/{version}/approve",
                               headers=stack.operator("approver"))
    approved.raise_for_status()
    return version
