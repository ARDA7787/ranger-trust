"""The MCP tool gateway (CONTRACTS §5): every agent tool call passes through here.

``POST /mcp/{server}`` speaks JSON-RPC 2.0 (``initialize``, ``tools/list``,
``tools/call``). For ``tools/call`` the gateway:

1. runs the decision pipeline (``ToolDecider``), which writes a decision record
   for every verdict before anything else happens;
2. on an enforced allow, writes the outcome ``dispatched``, mints an
   operation credential for exactly this call, and forwards it to the upstream
   tool server with ``Idempotency-Key = operation_id``;
3. writes ``confirmed`` / ``failed`` / ``outcome_unknown`` (timeout) and returns
   the upstream result with ``_meta["warpy/operation_id"]``.

It also tracks in-flight calls per grant: when the replica applies a
``grant.revoked`` covering one, we record ``cancel_failed`` ("not supported by
upstream"): a committed upstream call cannot be recalled, and the evidence must
say so honestly instead of pretending it was cancelled.

Calls with a missing or invalid token are reported to control as sightings, in a
background thread, so a slow control plane never slows the hot path.
"""

import logging
import queue
import re
import threading
import time
from contextlib import asynccontextmanager
from typing import Any, Literal

import httpx
from fastapi import Body, FastAPI, Header
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from warpy.core import ids
from warpy.core.claims import CONTROL_ISSUER, GATEWAY_AUDIENCE, GrantClaims
from warpy.core.evidence import Outcome
from warpy.core.scope import matches
from warpy.core.tokens import TYP_GRANT
from warpy.enforce.auth import JwksCache, boundary_assertion, boundary_headers
from warpy.enforce.credentials import mint_operation_credential
from warpy.enforce.decide import Denied, ToolDecider, ToolDecision
from warpy.enforce.evidence_log import EvidenceLog, EvidenceWriteError
from warpy.enforce.replica import Replica
from warpy.ranger.pdp import RangerPdpClient

log = logging.getLogger(__name__)

PROTOCOL_VERSION = "2025-06-18"
DENIED_CODE = -32003  # warpy denied the call (CONTRACTS §5)
UPSTREAM_ERROR_CODE = -32004  # the call was allowed but the upstream failed or timed out
_OPERATION_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class GatewaySettings(BaseModel):
    boundary_id: str = "gateway-1"
    control_url: str
    key_pem: str
    upstreams: dict[str, str]  # server name -> tool server base URL (we POST to {url}/mcp)
    mode: Literal["enforce", "observe"] = "enforce"
    ranger_pdp_url: str | None = None
    ranger_pdp_bearer_token: str | None = None
    log_path: str = ".warpy/gateway-1.log.db"
    lease_seconds: float = 10.0
    upstream_timeout: float = 30.0


class Gateway:
    """Everything behind the HTTP routes. Built by ``create_gateway_app``."""

    def __init__(self, settings: GatewaySettings, replica: Replica, engine: RangerPdpClient, evidence: EvidenceLog,
                 grant_jwks, upstream_client: httpx.Client, control_client: httpx.Client) -> None:
        self.settings = settings
        self.replica = replica
        self.evidence = evidence
        self.grant_jwks = grant_jwks
        self.decider = ToolDecider(settings.boundary_id, replica, engine, evidence, grant_jwks, settings.mode)
        self.upstream_client = upstream_client
        self.control_client = control_client
        self._in_flight: dict[str, tuple[str, set[str]]] = {}  # operation_id -> (tenant, grant chain)
        self._in_flight_lock = threading.Lock()
        self._sightings: queue.Queue = queue.Queue(maxsize=1000)
        self._sighting_worker = threading.Thread(target=self._post_sightings, name="gateway-sightings", daemon=True)
        self._sighting_worker.start()
        replica.add_revoked_listener(self.on_revoked)

    # ----- JSON-RPC ------------------------------------------------------------

    def handle(self, server: str, payload: Any, token: str | None) -> dict | None:
        """Handle one JSON-RPC message. Returns the response, or None for a notification."""
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
            return _error(None, -32600, "invalid JSON-RPC request")
        request_id = payload.get("id")
        if "id" not in payload:
            return None  # notifications (e.g. notifications/initialized) need no answer
        method, params = payload["method"], payload.get("params") or {}
        if not isinstance(params, dict):
            return _error(request_id, -32602, "params must be an object")
        if method == "initialize":
            return _result(request_id, {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "warpy-gateway", "version": "0.1.0"},
            })
        if method == "tools/list":
            return self.list_tools(request_id, server, token)
        if method == "tools/call":
            return self.call_tool(request_id, server, params, token)
        return _error(request_id, -32601, f"method {method!r} not found")

    def list_tools(self, request_id: Any, server: str, token: str | None) -> dict:
        """Tools of ``server`` in the tenant's active bundle that the grant chain's scope covers."""
        try:
            grant = GrantClaims.model_validate(
                self.grant_jwks.verify(token or "", typ=TYP_GRANT, audience=GATEWAY_AUDIENCE, issuer=CONTROL_ISSUER)
            )
        except Exception as exc:
            return _error(request_id, DENIED_CODE, "warpy denied: invalid_token", {"reason": "invalid_token", "detail": str(exc)})
        tools = []
        with self.replica.locked() as state:
            bundle = state.bundles.get(grant.tenant)
            if bundle is not None and self.replica.is_fresh() and not state.chain_problems(grant.grant_id):
                chain = state.grant_chain(grant.grant_id)
                presented = chain[0]
                if (presented.tenant, presented.deployment_id, presented.run_id) != (grant.tenant, grant.act.sub, grant.act.run):
                    return _result(request_id, {"tools": tools})
                for tool in bundle.tools.values():
                    covered = all(any(matches(p, tool.full_name) for p in g.scope.tools) for g in chain)
                    if tool.server == server and covered:
                        tools.append({"name": tool.name, "description": tool.description, "inputSchema": _input_schema(tool)})
        return _result(request_id, {"tools": tools})

    def call_tool(self, request_id: Any, server: str, params: dict, token: str | None) -> dict:
        name, arguments = params.get("name"), params.get("arguments", {})
        metadata = params.get("_meta", {})
        if not isinstance(metadata, dict):
            return _error(request_id, -32602, "params._meta must be an object")
        operation_id = metadata.get("warpy/operation_id")
        if not isinstance(name, str) or not name:
            return _error(request_id, -32602, "params.name must be a tool name")
        if operation_id is not None and (not isinstance(operation_id, str) or not _OPERATION_ID.match(operation_id)):
            return _error(request_id, -32602, "_meta.warpy/operation_id must match [A-Za-z0-9_.:-]{1,128}")
        if server not in self.settings.upstreams:
            return _error(request_id, -32602, f"unknown server {server!r}")

        decision = self.decider.decide(token, server, name, arguments, operation_id)
        if decision.reason == "invalid_token":
            self._queue_sighting(decision, token)
        if not decision.enforced and decision.reason not in {"invalid_token", "evidence_unavailable"}:
            return _result(request_id, {
                "verdict": decision.verdict, "reason": decision.reason, "detail": decision.detail,
                **decision.error_fields,
                "_meta": {"warpy/operation_id": decision.operation_id, "warpy/observe": True},
            })
        if not decision.dispatch:
            data = {
                "operation_id": decision.operation_id, "reason": decision.reason,
                "detail": decision.detail, **decision.error_fields,
            }
            if decision.reason == "approval_required":
                data["op_hash"] = decision.op_hash
            return _error(request_id, DENIED_CODE, f"warpy denied: {decision.reason}", data)
        return self.dispatch(request_id, decision)

    # ----- dispatch and outcomes -----------------------------------------------

    def dispatch(self, request_id: Any, decision: ToolDecision) -> dict:
        """Forward an enforced allow upstream and record what happened."""
        op = decision.operation_id
        try:
            self.decider.check_before_dispatch(decision)
            credential = mint_operation_credential(
                boundary_id=self.settings.boundary_id, key_pem=self.settings.key_pem, grant=decision.grant,
                operation_id=op, server=decision.server, tool_name=decision.tool_name, tool=decision.tool,
                args=decision.args, resource=decision.resource, recipient=decision.recipient,
                request_digest=decision.request_digest, policy_version=decision.policy_version,
                chain_expires_at=decision.chain_expires_at,
            )
            self._outcome(decision, "dispatched", {"upstream": decision.server})
            # Durable writing and signing may outlast the lease checked above.
            def register_dispatch() -> None:
                with self._in_flight_lock:
                    self._in_flight[op] = (decision.tenant, set(decision.grant_chain))

            self.decider.check_before_dispatch(decision, register_dispatch)
        except Denied as denied:
            detail = {"operation_id": op, "reason": denied.reason, "detail": denied.detail, **denied.error_fields}
            if denied.op_hash is not None:
                detail["op_hash"] = denied.op_hash
            self._safe_outcome(decision, "failed", detail)
            return _error(request_id, DENIED_CODE, f"warpy denied: {denied.reason}", detail)
        except EvidenceWriteError as exc:
            return _error(request_id, DENIED_CODE, "warpy denied: evidence_unavailable",
                          {"operation_id": op, "reason": "evidence_unavailable", "detail": str(exc)})
        body = {"jsonrpc": "2.0", "id": op, "method": "tools/call", "params": {"name": decision.tool_name, "arguments": decision.args}}
        headers = {"Authorization": f"Bearer {credential}", "Idempotency-Key": op}
        try:
            response = self.upstream_client.post(
                f"{self.settings.upstreams[decision.server].rstrip('/')}/mcp", json=body, headers=headers,
                timeout=self.settings.upstream_timeout,
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:  # never reached the upstream
            return self._upstream_failed(request_id, decision, "failed", f"upstream unreachable: {exc}")
        except Exception as exc:  # timed out or broke mid-call: it may or may not have happened
            return self._upstream_failed(request_id, decision, "outcome_unknown", f"no answer from upstream: {exc!r}")
        finally:
            with self._in_flight_lock:
                self._in_flight.pop(op, None)
        try:
            answer = response.json()
        except ValueError:
            answer = None
        if response.status_code != 200 or not isinstance(answer, dict):
            return self._upstream_failed(request_id, decision, "failed", f"upstream returned HTTP {response.status_code}")
        if "error" in answer:
            self._safe_outcome(decision, "failed", {"error": answer["error"]})
            error = answer["error"] if isinstance(answer["error"], dict) else {"code": UPSTREAM_ERROR_CODE, "message": str(answer["error"])}
            error.setdefault("data", {})
            if isinstance(error["data"], dict):
                error["data"]["operation_id"] = op
            return {"jsonrpc": "2.0", "id": request_id, "error": error}
        result = answer.get("result") if isinstance(answer.get("result"), dict) else {"value": answer.get("result")}
        status = "failed" if result.get("isError") else "confirmed"
        self._safe_outcome(decision, status, {}, receipt=(result.get("_meta") or {}).get("warpy/receipt"))
        result.setdefault("_meta", {})["warpy/operation_id"] = op
        return _result(request_id, result)

    def on_revoked(self, grant_ids: list[str]) -> None:
        """Replica callback: record a cancellation outcome for in-flight calls under revoked grants."""
        revoked = set(grant_ids)
        with self._in_flight_lock:
            affected = [(op, tenant) for op, (tenant, chain) in self._in_flight.items() if chain & revoked]
        for op, tenant in affected:
            try:
                self.evidence.add_outcome(Outcome(
                    outcome_id=ids.new_id("out"), tenant=tenant, boundary_id=self.settings.boundary_id,
                    operation_id=op, status="cancel_failed", at=time.time(),
                    detail={"detail": "not supported by upstream", "revoked_grants": sorted(revoked)},
                ))
            except EvidenceWriteError:
                log.exception("could not record cancellation outcome for %s", op)

    def _upstream_failed(self, request_id: Any, decision: ToolDecision, status: str, detail: str) -> dict:
        self._safe_outcome(decision, status, {"detail": detail})
        return _error(request_id, UPSTREAM_ERROR_CODE, "warpy: upstream_error",
                      {"operation_id": decision.operation_id, "reason": "upstream_error", "detail": detail})

    def _outcome(self, decision: ToolDecision, status: str, detail: dict, receipt: dict | None = None) -> None:
        self.evidence.add_outcome(Outcome(
            outcome_id=ids.new_id("out"), tenant=decision.tenant, boundary_id=self.settings.boundary_id,
            operation_id=decision.operation_id, status=status, at=time.time(), detail=detail,
            receipt=receipt if isinstance(receipt, dict) else None,
        ))

    def _safe_outcome(self, decision: ToolDecision, status: str, detail: dict, receipt: dict | None = None) -> None:
        """After dispatch the call already happened; a failed outcome write is logged, not raised."""
        try:
            self._outcome(decision, status, detail, receipt)
        except EvidenceWriteError:
            log.exception("could not record %s outcome for %s", status, decision.operation_id)

    # ----- sightings -----------------------------------------------------------

    def _queue_sighting(self, decision: ToolDecision, token: str | None) -> None:
        sighting = {
            "tenant": decision.tenant,
            "source": self.settings.boundary_id,
            "kind": "missing_token" if not token else "invalid_token",
            "detail": {"server": decision.server, "tool": decision.tool_name, "operation_id": decision.operation_id, "error": decision.detail},
        }
        try:
            self._sightings.put_nowait(sighting)
        except queue.Full:
            log.warning("sighting queue full, dropping sighting for %s", decision.operation_id)

    def _post_sightings(self) -> None:
        while True:
            sighting = self._sightings.get()
            if sighting is None:
                return
            try:
                headers = boundary_headers(self.settings.boundary_id, self.settings.key_pem)
                self.control_client.post(f"{self.settings.control_url.rstrip('/')}/v1/sightings", json=sighting, headers=headers)
            except Exception as exc:  # best effort: the decision record already holds the deny
                log.warning("could not post sighting: %s", exc)

    def close(self) -> None:
        self._sightings.put(None)
        self._sighting_worker.join(timeout=2.0)


def create_gateway_app(
    settings: GatewaySettings,
    *,
    replica: Replica | None = None,
    engine: RangerPdpClient | None = None,
    evidence_log: EvidenceLog | None = None,
    grant_jwks=None,
    upstream_client: httpx.Client | None = None,
    control_client: httpx.Client | None = None,
) -> FastAPI:
    """Build the gateway app. Parts passed in (for tests) are used as-is and NOT started or stopped by the app."""
    owns_replica, owns_log = replica is None, evidence_log is None
    owns_policy_client = engine is None
    if engine is None:
        if not settings.ranger_pdp_url:
            raise ValueError("the gateway requires a Ranger PDP URL")
        engine = RangerPdpClient(settings.ranger_pdp_url, bearer_token=settings.ranger_pdp_bearer_token)
    replica = replica or Replica(settings.control_url, settings.boundary_id, settings.key_pem, settings.lease_seconds)
    evidence = evidence_log or EvidenceLog(settings.log_path)
    control_client = control_client or httpx.Client(timeout=5.0)
    grant_jwks = grant_jwks or JwksCache(f"{settings.control_url.rstrip('/')}/.well-known/jwks.json", client=control_client)
    gateway = Gateway(settings, replica, engine, evidence, grant_jwks, upstream_client or httpx.Client(), control_client)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if owns_replica:
            replica.start()
        if owns_log:
            def assertion() -> str:
                return boundary_assertion(settings.boundary_id, settings.key_pem)

            evidence.start_exporter(settings.control_url, assertion)
            evidence.start_anomaly_reporter(settings.control_url, assertion, client=control_client)
        try:
            yield
        finally:
            if owns_replica:
                replica.stop()
            if owns_log:
                evidence.close()
            gateway.close()
            if owns_policy_client:
                engine.close()

    app = FastAPI(title="warpy gateway", lifespan=lifespan)
    app.state.gateway = gateway

    @app.post("/mcp/{server}")
    def mcp(server: str, payload: Any = Body(None), authorization: str | None = Header(None)) -> Response:
        token = authorization[len("Bearer "):].strip() if authorization and authorization.startswith("Bearer ") else None
        answer = gateway.handle(server, payload, token)
        if answer is None:
            return Response(status_code=202)
        return JSONResponse(answer)

    @app.get("/healthz")
    def healthz() -> dict:
        checkpoint = replica.checkpoint()
        return {"ok": True, "seq": checkpoint.seq, "lease_until": checkpoint.lease_until, "fresh": checkpoint.fresh,
                "policy_versions": replica.policy_versions(), "mode": settings.mode, "guard_ready": evidence.guard_ready}

    return app


def _input_schema(tool) -> dict:
    return {
        "type": "object",
        "properties": {arg.name: {"type": arg.type} for arg in tool.args},
        "required": [arg.name for arg in tool.args if arg.required],
        "additionalProperties": False,
    }


def _result(request_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str, data: dict | None = None) -> dict:
    error: dict = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}
