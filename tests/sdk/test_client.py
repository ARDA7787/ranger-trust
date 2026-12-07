"""GovernedRun against a fake warpy-control + fake gateway (one small FastAPI app).

Checks the exact wire format: the RFC 8693 form fields, the JSON-RPC body, and
how gateway denies map to ToolDenied.
"""

import json
import time
from urllib.parse import parse_qs

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warpy.core.claims import ActorAssertion
from warpy.core.scope import Scope
from warpy.core.tokens import (
    TOKEN_TYPE_GRANT,
    TOKEN_TYPE_JWT,
    TOKEN_TYPE_MANDATE,
    TOKEN_TYPE_TASK_ASSERTION,
    TYP_ACTOR,
    TYP_GRANT,
    generate_private_key_pem,
    make_jwks,
    public_jwk,
    sign_jwt,
    verify_jwt,
)
from warpy.sdk import GovernedRun, GrantRequestFailed, ToolDenied, ToolError

BASE = "http://testserver"
ASSISTANT_KEY = generate_private_key_pem()
SPECIALIST_KEY = generate_private_key_pem()
CONTROL_KEY = generate_private_key_pem()


def _grant_token(grant_id: str) -> str:
    now = int(time.time())
    return sign_jwt({"sub": "maya", "grant_id": grant_id, "iat": now, "exp": now + 3600}, CONTROL_KEY, "control", TYP_GRANT)


def make_fake(gateway_reply: dict | None = None) -> tuple[FastAPI, dict]:
    """A fake control + gateway. ``seen`` collects what the SDK sent."""
    app = FastAPI()
    seen: dict = {"exchanges": [], "rpc": [], "events": []}

    @app.post("/oauth/token")
    async def token(request: Request) -> dict:
        # Parse by hand: python-multipart (needed by request.form()) is not a dependency.
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        seen["exchanges"].append(form)
        n = len(seen["exchanges"])
        if form["subject_token"] == "bad-assertion":
            from fastapi.responses import JSONResponse

            return JSONResponse({"error": "invalid_grant", "error_description": "bad signature"}, status_code=400)
        return {
            "access_token": _grant_token(f"grt_{n}"),
            "issued_token_type": TOKEN_TYPE_GRANT,
            "token_type": "Bearer",
            "expires_in": 3600,
            "grant_id": f"grt_{n}",
            "run_id": f"run_{n}",
        }

    @app.post("/mcp/{server}")
    async def mcp(server: str, request: Request) -> dict:
        body = await request.json()
        seen["rpc"].append({"server": server, "body": body, "auth": request.headers.get("authorization")})
        if gateway_reply is not None:
            return {"jsonrpc": "2.0", "id": body["id"], **gateway_reply}
        return {"jsonrpc": "2.0", "id": body["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}

    @app.post("/v1/runtime-events")
    async def events(request: Request) -> dict:
        seen["events"].append({"body": await request.json(), "auth": request.headers.get("authorization")})
        return {"ok": True}

    return app, seen


def start_run(app: FastAPI, scope: dict | None = None) -> GovernedRun:
    return GovernedRun.start(
        BASE, BASE, "acme", "dep-claims-assistant", ASSISTANT_KEY, "task-jwt", scope=scope, http=TestClient(app)
    )


def test_start_sends_rfc8693_form_with_signed_actor_assertion() -> None:
    app, seen = make_fake()
    run = start_run(app)
    form = seen["exchanges"][0]
    assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert form["subject_token"] == "task-jwt"
    assert form["subject_token_type"] == TOKEN_TYPE_TASK_ASSERTION
    assert form["actor_token_type"] == TOKEN_TYPE_JWT
    assert "scope" not in form
    jwks = make_jwks(public_jwk(ASSISTANT_KEY, "dep-claims-assistant"))
    claims = ActorAssertion.model_validate(verify_jwt(form["actor_token"], jwks, typ=TYP_ACTOR, audience="warpy"))
    assert claims.iss == claims.sub == "dep-claims-assistant"
    assert claims.tenant == "acme"
    assert claims.exp - claims.iat <= 300
    assert (run.grant_id, run.run_id) == ("grt_1", "run_1")
    assert run.expires_at > time.time()


def test_requested_scope_is_sent_as_json() -> None:
    app, seen = make_fake()
    start_run(app, scope={"tools": ["claims/get_claim"], "resources": ["case:C-184"]})
    scope = Scope.model_validate(json.loads(seen["exchanges"][0]["scope"]))
    assert scope.tools == ["claims/get_claim"]
    assert scope.resources == ["case:C-184"]


def test_actor_assertions_are_never_reused() -> None:
    app, seen = make_fake()
    start_run(app)
    start_run(app)
    first, second = (e["actor_token"] for e in seen["exchanges"])
    assert first != second


def test_start_mandate_uses_the_mandate_token_type() -> None:
    app, seen = make_fake()
    GovernedRun.start_mandate(
        BASE, BASE, "acme", "dep-nightly-report", ASSISTANT_KEY, "mdt-nightly-quality", http=TestClient(app)
    )
    assert seen["exchanges"][0]["subject_token"] == "mdt-nightly-quality"
    assert seen["exchanges"][0]["subject_token_type"] == TOKEN_TYPE_MANDATE


def test_exchange_error_raises_grant_request_failed() -> None:
    app, _ = make_fake()
    with pytest.raises(GrantRequestFailed) as error:
        GovernedRun.start(BASE, BASE, "acme", "dep-claims-assistant", ASSISTANT_KEY, "bad-assertion", http=TestClient(app))
    assert error.value.error == "invalid_grant"
    assert error.value.status_code == 400


def test_delegate_uses_parent_token_and_child_actor() -> None:
    app, seen = make_fake()
    parent = start_run(app)
    child = parent.delegate("dep-doc-specialist", SPECIALIST_KEY, scope={"tools": ["claims/read_documents"]})
    form = seen["exchanges"][1]
    assert form["subject_token"] == parent.token
    assert form["subject_token_type"] == TOKEN_TYPE_GRANT
    jwks = make_jwks(public_jwk(SPECIALIST_KEY, "dep-doc-specialist"))
    assert verify_jwt(form["actor_token"], jwks, typ=TYP_ACTOR, audience="warpy")["sub"] == "dep-doc-specialist"
    assert child.deployment_id == "dep-doc-specialist"
    assert child.parent is parent
    assert child.grant_id == "grt_2"


def test_call_tool_sends_jsonrpc_tools_call_with_grant_token() -> None:
    app, seen = make_fake()
    run = start_run(app)
    result = run.call_tool("claims/get_claim", {"case_id": "C-184"}, operation_id="op_fixed")
    call = seen["rpc"][0]
    assert call["server"] == "claims"
    assert call["auth"] == f"Bearer {run.token}"
    body = call["body"]
    assert body["jsonrpc"] == "2.0" and body["method"] == "tools/call"
    assert body["params"] == {
        "name": "get_claim",
        "arguments": {"case_id": "C-184"},
        "_meta": {"warpy/operation_id": "op_fixed"},
    }
    assert result["content"][0]["text"] == "ok"


def test_call_tool_generates_an_operation_id_when_none_given() -> None:
    app, seen = make_fake()
    start_run(app).call_tool("claims/get_claim", {"case_id": "C-184"})
    assert seen["rpc"][0]["body"]["params"]["_meta"]["warpy/operation_id"].startswith("op_")


def test_gateway_deny_raises_tool_denied_with_reason_and_op_hash() -> None:
    error = {
        "code": -32003,
        "message": "warpy denied: approval_required",
        "data": {"operation_id": "op_1", "reason": "approval_required", "detail": "needs approval", "op_hash": "sha256:ab"},
    }
    app, _ = make_fake({"error": error})
    with pytest.raises(ToolDenied) as denied:
        start_run(app).call_tool("claims/approve_payment", {"case_id": "C-184", "amount": 10})
    assert denied.value.reason == "approval_required"
    assert denied.value.operation_id == "op_1"
    assert denied.value.op_hash == "sha256:ab"
    assert denied.value.detail == "needs approval"


def test_other_jsonrpc_errors_raise_tool_error_not_denied() -> None:
    app, _ = make_fake({"error": {"code": -32602, "message": "invalid params"}})
    with pytest.raises(ToolError) as error:
        start_run(app).call_tool("claims/get_claim", {})
    assert not isinstance(error.value, ToolDenied)


def test_data_boundary_deny_inside_tool_result_raises_tool_denied() -> None:
    result = {
        "isError": True,
        "content": [{"type": "text", "text": "data read denied: dataset_denied"}],
        "structuredContent": {"error": "denied", "reason": "dataset_denied", "detail": "attachments denied"},
    }
    app, _ = make_fake({"result": result})
    with pytest.raises(ToolDenied) as denied:
        start_run(app).call_tool("claims/read_documents", {"case_id": "C-184"}, operation_id="op_x")
    assert denied.value.reason == "dataset_denied"
    assert denied.value.operation_id == "op_x"


@pytest.mark.parametrize(
    ("gateway_reply", "expected_op_id"),
    [
        (
            {
                "error": {
                    "code": -32003,
                    "message": "warpy denied: behavior_limit",
                    "data": {
                        "operation_id": "op_gw",
                        "reason": "behavior_limit",
                        "detail": "calls per minute limit exceeded",
                    },
                }
            },
            "op_gw",
        ),
        (
            {
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": "data read denied: behavior_limit"}],
                    "structuredContent": {
                        "error": "denied",
                        "reason": "behavior_limit",
                        "detail": "calls per minute limit exceeded",
                    },
                }
            },
            "op_caller",
        ),
    ],
)
def test_arbitrary_deny_reason_propagates_as_tool_denied(gateway_reply: dict, expected_op_id: str) -> None:
    app, _ = make_fake(gateway_reply)
    with pytest.raises(ToolDenied) as denied:
        start_run(app).call_tool("claims/get_claim", {"case_id": "C-184"}, operation_id="op_caller")
    assert isinstance(denied.value, ToolError)
    assert denied.value.reason == "behavior_limit"
    assert denied.value.operation_id == expected_op_id
    assert denied.value.op_hash is None
    assert denied.value.detail == "calls per minute limit exceeded"


def test_non_denied_mcp_error_result_raises_tool_error_not_denied() -> None:
    result = {
        "isError": True,
        "content": [{"type": "text", "text": "upstream validation failed"}],
        "structuredContent": {"error": "failed", "reason": "amount_too_high", "detail": "too high"},
    }
    app, _ = make_fake({"result": result})
    with pytest.raises(ToolError, match="upstream validation failed") as error:
        start_run(app).call_tool("claims/approve_payment", {"case_id": "C-184", "amount": 99999})
    assert not isinstance(error.value, ToolDenied)


def test_bad_tool_name_is_rejected_locally() -> None:
    app, _ = make_fake()
    with pytest.raises(ValueError):
        start_run(app).call_tool("get_claim", {})


def test_finish_sends_runtime_event_authenticated_as_the_deployment() -> None:
    app, seen = make_fake()
    run = start_run(app)
    run.finish()
    event = seen["events"][0]
    assert event["body"] == {"run_id": "run_1", "type": "finished", "detail": {}}
    jwks = make_jwks(public_jwk(ASSISTANT_KEY, "dep-claims-assistant"))
    token = event["auth"].removeprefix("Bearer ")
    assert verify_jwt(token, jwks, typ=TYP_ACTOR, audience="warpy")["sub"] == "dep-claims-assistant"
