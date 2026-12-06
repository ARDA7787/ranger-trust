"""The claims MCP tool server (audience ``claims-mcp``), sitting behind the warpy gateway.

Tools: get_claim, read_documents, send_summary, approve_payment, export_case.

Why it re-verifies: the gateway already decided the call, but this server only
trusts what it can check itself (defense in depth). It accepts a call only with
an operation credential that (1) is signed by a registered gateway boundary key,
(2) has ``typ`` warpy-op+jwt, ``aud`` containing claims-mcp and is unexpired, and
(3) names exactly this tool and these arguments. A stolen credential therefore
cannot be replayed against another tool or with other arguments.

Reads never touch the claims tables directly: get_claim, read_documents and
export_case ask the claims data service (``POST /v1/read``), forwarding the same
credential, so the data boundary makes its own decision per read and applies row
filters and masks. The read fields come from the connector manifest in
governance.yaml, the same file the policy bundle is compiled from.

Retries: the gateway sends ``Idempotency-Key: <operation_id>``. A key seen before
returns the stored result without repeating the side effect.
"""

import json
import sqlite3
import threading
import time
from pathlib import Path

import httpx
import jwt
import yaml
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from warpy.core import ids
from warpy.core.canonical import digest
from warpy.core.claims import OperationClaims
from warpy.core.tokens import TYP_OPERATION, TokenError, verify_jwt

AUDIENCE = "claims-mcp"
SERVER = "claims"
GOVERNANCE_PATH = Path(__file__).with_name("governance.yaml")
UNAUTHORIZED = -32001  # JSON-RPC error code for a rejected operation credential

IDEMPOTENCY_SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_results (
    idempotency_key TEXT PRIMARY KEY, tool TEXT, result_json TEXT, created_at REAL);
"""


class ToolFailure(Exception):
    """The tool could not complete. ``error`` is "denied" (data boundary said no) or "failed"."""

    def __init__(self, error: str, reason: str, detail: str, extra: dict | None = None) -> None:
        super().__init__(f"{error}: {reason}: {detail}")
        self.error = error
        self.reason = reason
        self.detail = detail
        self.extra = extra or {}


def load_tool_manifests(path: Path = GOVERNANCE_PATH) -> dict:
    """The claims connector's tools from governance.yaml: name -> {args, reads, ...}."""
    with open(path) as handle:
        return yaml.safe_load(handle)["connectors"][SERVER]["tools"]


def _rpc_error(request_id, code: int, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}, status_code=status)


def _tool_result(structured: dict, is_error: bool = False) -> dict:
    result = {"content": [{"type": "text", "text": json.dumps(structured, default=str)}], "structuredContent": structured}
    if structured.get("receipt"):
        # The gateway attaches this to its `confirmed` outcome, linking tool call and read.
        result["_meta"] = {"warpy/receipt": structured["receipt"]}
    if is_error:
        result["isError"] = True
    return result


class BoundaryKeys:
    """Caches control's boundary JWKS; refetches once when it sees an unknown key ID."""

    def __init__(self, url: str, http: httpx.Client) -> None:
        self.url = url
        self.http = http
        self.jwks: dict = {"keys": []}

    def refresh(self) -> None:
        response = self.http.get(self.url)
        response.raise_for_status()
        self.jwks = response.json()

    def verify(self, token: str) -> dict:
        try:
            return verify_jwt(token, self.jwks, typ=TYP_OPERATION, audience=AUDIENCE)
        except TokenError as exc:
            if "unknown signing key" not in str(exc):
                raise
        try:
            self.refresh()
        except httpx.HTTPError as exc:
            # Fail closed: without the keys we cannot trust any credential.
            raise TokenError(f"cannot fetch boundary keys: {exc}") from exc
        return verify_jwt(token, self.jwks, typ=TYP_OPERATION, audience=AUDIENCE)


def create_app(
    data_service_url: str,
    boundary_jwks_url: str,
    db_path: str | Path,
    trusted_gateways: tuple[str, ...] = ("gateway-1",),
    http: httpx.Client | None = None,
) -> FastAPI:
    """Build the claims MCP server. ``db_path`` is the claims business DB (seeded)."""
    app = FastAPI(title="claims MCP server")
    http = http or httpx.Client(timeout=10.0)
    keys = BoundaryKeys(boundary_jwks_url, http)
    manifests = load_tool_manifests()
    data_url = data_service_url.rstrip("/")
    with sqlite3.connect(db_path) as conn:
        conn.executescript(IDEMPOTENCY_SCHEMA)
    key_locks: dict[str, threading.Lock] = {}
    key_locks_guard = threading.Lock()

    def check_credential(authorization: str | None, name: str, arguments: dict, idempotency_key: str | None) -> tuple[OperationClaims, str]:
        """Return the verified operation claims and raw token, or raise TokenError."""
        if not authorization or not authorization.startswith("Bearer "):
            raise TokenError("missing operation credential")
        token = authorization.removeprefix("Bearer ")
        op = OperationClaims.model_validate(keys.verify(token))
        if op.iss not in trusted_gateways or jwt.get_unverified_header(token).get("kid") != op.iss:
            raise TokenError(f"credential not issued by a trusted gateway ({op.iss!r})")
        if op.tool != f"{SERVER}/{name}":
            raise TokenError(f"credential is for {op.tool!r}, not {SERVER}/{name}")
        if digest(op.args) != digest(arguments):
            raise TokenError("arguments differ from the approved arguments")
        if idempotency_key is not None and idempotency_key != op.operation_id:
            raise TokenError("Idempotency-Key does not match the credential's operation")
        return op, token

    def read(token: str, op: OperationClaims, tool: str, dataset: str, key: str) -> tuple[list[dict], dict]:
        """One protected read through the data boundary, with the manifest's fields."""
        mapping = next(r for r in manifests[tool]["reads"] if r["dataset"] == dataset)
        body = {"dataset": dataset, "key": key, "fields": mapping["fields"], "destination": op.recipient}
        try:
            response = http.post(f"{data_url}/v1/read", json=body, headers={"Authorization": f"Bearer {token}"})
        except httpx.HTTPError as exc:
            raise ToolFailure("failed", "upstream_error", f"data service unreachable: {exc}") from exc
        if response.status_code == 403:
            denied = response.json()
            raise ToolFailure("denied", denied.get("reason", "unknown"), denied.get("detail", ""),
                              {"read_operation_id": denied.get("read_operation_id")})
        if response.status_code != 200:
            raise ToolFailure("failed", "upstream_error", f"data service returned {response.status_code}")
        payload = response.json()
        return payload["rows"], payload["receipt"]

    def run_tool(name: str, args: dict, op: OperationClaims, token: str) -> dict:
        case_id = args["case_id"]
        if name == "get_claim":
            rows, receipt = read(token, op, name, "claims", case_id)
            if not rows:
                raise ToolFailure("failed", "not_found", f"no claim {case_id} visible")
            return {"claim": rows[0], "receipt": receipt}
        if name == "read_documents":
            rows, receipt = read(token, op, name, "attachments", case_id)
            return {"case_id": case_id, "documents": rows, "receipt": receipt}
        if name == "export_case":
            rows, receipt = read(token, op, name, "claims", case_id)
            return {"case_id": case_id, "recipient": args["recipient"], "export": rows, "receipt": receipt}
        if name == "send_summary":
            message_id = ids.new_id("msg")
            with sqlite3.connect(db_path) as conn:
                conn.execute(
                    "INSERT INTO sent_messages VALUES (?, ?, ?, ?, ?, ?)",
                    (message_id, case_id, args["recipient"], args["summary"], op.operation_id, time.time()),
                )
            return {"message_id": message_id, "case_id": case_id, "recipient": args["recipient"]}
        if name == "approve_payment":
            with sqlite3.connect(db_path) as conn:
                row = conn.execute("SELECT amount FROM claims WHERE case_id = ?", (case_id,)).fetchone()
                if row is None:
                    raise ToolFailure("failed", "not_found", f"no claim {case_id}")
                if float(args["amount"]) > row[0]:
                    raise ToolFailure("failed", "amount_too_high", f"{args['amount']} exceeds the claimed {row[0]}")
                conn.execute("UPDATE claims SET status = 'payment_approved' WHERE case_id = ?", (case_id,))
            return {"case_id": case_id, "amount": args["amount"], "status": "payment_approved"}
        raise ToolFailure("failed", "unknown_tool", name)

    def call_once(key: str, name: str, args: dict, op: OperationClaims, token: str) -> dict:
        """Run the tool at most once per (grant, idempotency key); replay the stored result after that."""
        with key_locks_guard:
            lock = key_locks.setdefault(key, threading.Lock())
        with lock:
            with sqlite3.connect(db_path) as conn:
                stored = conn.execute("SELECT result_json FROM tool_results WHERE idempotency_key = ?", (key,)).fetchone()
            if stored:
                return json.loads(stored[0])
            result = _tool_result(run_tool(name, args, op, token))
            # Only successes are stored: a failed call had no side effect and may be retried.
            with sqlite3.connect(db_path) as conn:
                conn.execute("INSERT INTO tool_results VALUES (?, ?, ?, ?)", (key, name, json.dumps(result), time.time()))
            return result

    @app.post("/mcp")
    def mcp(
        body: dict,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ) -> JSONResponse:
        """JSON-RPC entry point: initialize and tools/call."""
        request_id = body.get("id")
        method = body.get("method")
        if method == "initialize":
            return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "claims-mcp", "version": "0.1.0"}}})
        if method != "tools/call":
            return _rpc_error(request_id, -32601, f"method {method!r} not supported")
        params = body.get("params") or {}
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in manifests:
            return _rpc_error(request_id, -32602, f"unknown tool {name!r}")
        missing = [arg for arg in manifests[name]["args"] if arg not in args]
        if missing:
            return _rpc_error(request_id, -32602, f"missing arguments: {missing}")
        try:
            op, token = check_credential(authorization, name, args, idempotency_key)
        except (TokenError, ValueError) as exc:
            return _rpc_error(request_id, UNAUTHORIZED, f"operation credential rejected: {exc}", status=401)
        # Operation IDs can be chosen by the client, so scope the key to the grant:
        # one caller must never replay another caller's stored result.
        key = f"{op.grant_id}:{idempotency_key or op.operation_id}"
        try:
            result = call_once(key, name, args, op, token)
        except ToolFailure as failure:
            result = _tool_result({"error": failure.error, "reason": failure.reason, "detail": failure.detail,
                                   **failure.extra}, is_error=True)
        return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": result})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    return app
