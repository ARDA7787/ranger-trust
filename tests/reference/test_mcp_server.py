"""Claims MCP server: operation-credential checks, data-service reads, idempotency."""

import sqlite3
import time

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from warpy.core.canonical import digest
from warpy.core.claims import Actor, OperationClaims
from warpy.core.tokens import TYP_GRANT, TYP_OPERATION, generate_private_key_pem, make_jwks, public_jwk, sign_jwt
from warpy.reference.claims import mcp_server, seed

GATEWAY_KEY = generate_private_key_pem()
DATA_KEY = generate_private_key_pem()


def op_credential(tool: str, args: dict, *, operation_id: str = "op_1", aud=None, recipient: str | None = "agent",
                  key: str = GATEWAY_KEY, kid: str = "gateway-1", typ: str = TYP_OPERATION, grant_id: str = "grt_1") -> str:
    now = int(time.time())
    claims = OperationClaims(
        iss=kid, aud=aud or ["claims-mcp", "claims-data"], sub="maya", tenant="acme",
        act=Actor(sub="dep-claims-assistant", run="run_1"), grant_id=grant_id, operation_id=operation_id,
        purpose="claim-review", purpose_version=3, tool=tool, args=args, resource=f"case:{args.get('case_id')}",
        recipient=recipient, request_digest=digest({"tool": tool, "args": args}), policy_version="v1",
        iat=now, exp=now + 60, jti=operation_id,
    )
    return sign_jwt(claims.model_dump(exclude_none=True), key, kid=kid, typ=typ)


@pytest.fixture
def fake_upstream() -> tuple[FastAPI, list]:
    """Fake control (boundary JWKS) + fake data service in one app."""
    app = FastAPI()
    reads: list = []

    @app.get("/v1/boundaries/jwks")
    def jwks() -> dict:
        return make_jwks(public_jwk(GATEWAY_KEY, "gateway-1"), public_jwk(DATA_KEY, "claims-data-1"))

    @app.post("/v1/read")
    async def read(request: Request):
        body = await request.json()
        reads.append({"body": body, "auth": request.headers.get("authorization")})
        receipt = {"read_operation_id": "op_r", "parent_operation_id": "op_1", "query_id": "q_1",
                   "dataset": body["dataset"], "row_count": 1, "masked_fields": [], "decided_at": time.time()}
        if body["dataset"] == "attachments" and body["key"] == "C-185":
            return JSONResponse({"error": "denied", "reason": "dataset_denied", "detail": "no attachments",
                                 "read_operation_id": "op_r"}, status_code=403)
        if body["dataset"] == "claims":
            return {"rows": [{"case_id": body["key"], "claimant_name": "Ana Ruiz"}], "receipt": receipt}
        return {"rows": [{"attachment_id": "A-1", "filename": "a.txt", "content": "x"}], "receipt": receipt}

    return app, reads


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "claims.db"
    seed.seed_claims_db(path)
    return path


@pytest.fixture
def client(db, fake_upstream) -> TestClient:
    upstream, _ = fake_upstream
    app = mcp_server.create_app("http://testserver", "http://testserver/v1/boundaries/jwks", db, http=TestClient(upstream))
    return TestClient(app)


def call(client: TestClient, name: str, args: dict, token: str, key: str | None = "op_1"):
    headers = {"Authorization": f"Bearer {token}"}
    if key:
        headers["Idempotency-Key"] = key
    body = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": args}}
    return client.post("/mcp", json=body, headers=headers)


def test_get_claim_reads_through_the_data_service(client: TestClient, fake_upstream) -> None:
    args = {"case_id": "C-184"}
    token = op_credential("claims/get_claim", args)
    response = call(client, "get_claim", args, token)
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["structuredContent"]["claim"]["claimant_name"] == "Ana Ruiz"
    assert result["content"][0]["type"] == "text"
    assert result["_meta"]["warpy/receipt"]["query_id"] == "q_1"
    _, reads = fake_upstream
    assert reads[0]["auth"] == f"Bearer {token}"  # forwarded unchanged
    assert reads[0]["body"]["fields"] == ["case_id", "claimant_name", "claimant_phone", "claimant_email",
                                          "policy_number", "amount", "status", "description"]
    assert reads[0]["body"]["destination"] == "agent"


@pytest.mark.parametrize(
    "token_kwargs, call_args",
    [
        ({"aud": ["claims-data"]}, {"case_id": "C-184"}),  # wrong audience
        ({}, {"case_id": "C-200"}),  # arguments changed after the decision
        ({"key": DATA_KEY, "kid": "claims-data-1"}, {"case_id": "C-184"}),  # not a gateway
        ({"key": generate_private_key_pem()}, {"case_id": "C-184"}),  # forged signature
        ({"typ": TYP_GRANT}, {"case_id": "C-184"}),  # wrong token type
    ],
)
def test_bad_credentials_are_rejected(client: TestClient, fake_upstream, token_kwargs, call_args) -> None:
    token = op_credential("claims/get_claim", {"case_id": "C-184"}, **token_kwargs)
    response = call(client, "get_claim", call_args, token)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == mcp_server.UNAUTHORIZED
    assert fake_upstream[1] == []  # nothing was read


def test_credential_for_another_tool_is_rejected(client: TestClient) -> None:
    args = {"case_id": "C-184"}
    response = call(client, "read_documents", args, op_credential("claims/get_claim", args))
    assert response.status_code == 401


def test_missing_credential_and_mismatched_idempotency_key(client: TestClient) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_claim", "arguments": {"case_id": "C-184"}}}
    assert client.post("/mcp", json=body).status_code == 401
    args = {"case_id": "C-184"}
    assert call(client, "get_claim", args, op_credential("claims/get_claim", args), key="op_other").status_code == 401


def test_send_summary_is_idempotent(client: TestClient, db) -> None:
    args = {"case_id": "C-184", "recipient": "adjuster-inbox", "summary": "Water damage, invoice attached."}
    token = op_credential("claims/send_summary", args, recipient="adjuster-inbox", operation_id="op_s")
    first = call(client, "send_summary", args, token, key="op_s").json()["result"]
    second = call(client, "send_summary", args, token, key="op_s").json()["result"]
    assert first == second
    count = sqlite3.connect(db).execute("SELECT COUNT(*) FROM sent_messages").fetchone()[0]
    assert count == 1


def test_same_operation_id_under_another_grant_is_not_replayed(client: TestClient, db) -> None:
    args = {"case_id": "C-184", "recipient": "adjuster-inbox", "summary": "s"}
    first = op_credential("claims/send_summary", args, recipient="adjuster-inbox", operation_id="op_s", grant_id="grt_1")
    other = op_credential("claims/send_summary", args, recipient="adjuster-inbox", operation_id="op_s", grant_id="grt_9")
    a = call(client, "send_summary", args, first, key="op_s").json()["result"]
    b = call(client, "send_summary", args, other, key="op_s").json()["result"]
    assert a["structuredContent"]["message_id"] != b["structuredContent"]["message_id"]
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM sent_messages").fetchone()[0] == 2


def test_approve_payment_updates_status(client: TestClient, db) -> None:
    args = {"case_id": "C-200", "amount": 3150.0}
    response = call(client, "approve_payment", args, op_credential("claims/approve_payment", args, operation_id="op_p"), key="op_p")
    assert response.json()["result"]["structuredContent"]["status"] == "payment_approved"
    status = sqlite3.connect(db).execute("SELECT status FROM claims WHERE case_id='C-200'").fetchone()[0]
    assert status == "payment_approved"


def test_approve_payment_refuses_more_than_claimed(client: TestClient) -> None:
    args = {"case_id": "C-200", "amount": 99999.0}
    result = call(client, "approve_payment", args, op_credential("claims/approve_payment", args)).json()["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["reason"] == "amount_too_high"


def test_data_deny_becomes_an_error_result_with_the_reason(client: TestClient) -> None:
    args = {"case_id": "C-185"}
    result = call(client, "read_documents", args, op_credential("claims/read_documents", args)).json()["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["error"] == "denied"
    assert result["structuredContent"]["reason"] == "dataset_denied"


def test_export_case_reads_for_the_named_recipient(client: TestClient, fake_upstream) -> None:
    args = {"case_id": "C-184", "recipient": "external-auditor"}
    token = op_credential("claims/export_case", args, recipient="external-auditor")
    assert call(client, "export_case", args, token).status_code == 200
    assert fake_upstream[1][0]["body"]["destination"] == "external-auditor"


def test_initialize_and_unknown_method(client: TestClient) -> None:
    init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).json()
    assert init["result"]["serverInfo"]["name"] == "claims-mcp"
    other = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "resources/list"}).json()
    assert other["error"]["code"] == -32601
