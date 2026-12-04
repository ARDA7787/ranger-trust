"""Claims business system: assignment check, signed task assertions, withdrawal via control."""

import time

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warpy.core.claims import TaskAssertion
from warpy.core.tokens import TYP_TASK_ASSERTION, generate_private_key_pem, verify_jwt
from warpy.reference.claims import business, seed

KEY = generate_private_key_pem()


@pytest.fixture
def fake_control() -> tuple[FastAPI, list]:
    app = FastAPI()
    calls: list = []

    @app.post("/v1/subjects/{principal}/revoke")
    async def revoke(principal: str, request: Request) -> dict:
        calls.append((principal, await request.json(), request.headers.get("authorization")))
        return {"revocation_id": "rvk_1", "seq": 9, "committed_at": time.time(), "grant_ids": ["grt_1", "grt_2"]}

    return app, calls


@pytest.fixture
def client(tmp_path, fake_control) -> TestClient:
    db = tmp_path / "claims.db"
    seed.seed_claims_db(db)
    control_app, _ = fake_control
    app = business.create_app(KEY, db, "http://testserver", "dev-claims-system", http=TestClient(control_app))
    return TestClient(app)


def test_assigned_adjuster_gets_a_verifiable_task_assertion(client: TestClient) -> None:
    response = client.post("/tasks", json={"case_id": "C-184", "purpose": "claim-review"}, headers={"X-Demo-User": "maya"})
    assert response.status_code == 200
    jwks = client.get("/.well-known/jwks.json").json()
    claims = TaskAssertion.model_validate(
        verify_jwt(response.json()["task_assertion"], jwks, typ=TYP_TASK_ASSERTION, audience="warpy", issuer="claims-system")
    )
    assert claims.sub == "maya" and claims.tenant == "acme"
    assert (claims.purpose, claims.purpose_version) == ("claim-review", 3)
    assert claims.resources == ["case:C-184"]
    assert claims.exp - claims.iat == 300


def test_unassigned_case_is_refused(client: TestClient) -> None:
    for user, case_id in [("maya", "C-200"), ("dev", "C-184"), ("maya", "C-201"), ("maya", "C-999")]:
        response = client.post("/tasks", json={"case_id": case_id}, headers={"X-Demo-User": user})
        assert response.status_code == 403, (user, case_id)


def test_missing_user_and_unknown_purpose(client: TestClient) -> None:
    assert client.post("/tasks", json={"case_id": "C-184"}).status_code == 401
    response = client.post("/tasks", json={"case_id": "C-184", "purpose": "quality-sampling"}, headers={"X-Demo-User": "maya"})
    assert response.status_code == 400


def test_withdraw_revokes_the_users_grants_at_control(client: TestClient, fake_control) -> None:
    _, calls = fake_control
    response = client.post("/tasks/withdraw", json={}, headers={"X-Demo-User": "maya"})
    assert response.status_code == 200
    assert response.json()["grant_ids"] == ["grt_1", "grt_2"]
    principal, body, auth = calls[0]
    assert principal == "maya"
    assert auth == "Bearer dev-claims-system"
    assert body["purpose"] == "claim-review" and "resource" not in body


def test_withdraw_one_case_filters_by_resource(client: TestClient, fake_control) -> None:
    _, calls = fake_control
    client.post("/tasks/withdraw", json={"case_id": "C-184"}, headers={"X-Demo-User": "maya"})
    assert calls[0][1]["resource"] == "case:C-184"


def test_withdraw_fails_closed_when_control_refuses(tmp_path) -> None:
    db = tmp_path / "claims.db"
    seed.seed_claims_db(db)
    empty_control = TestClient(FastAPI())  # every path is 404
    app = business.create_app(KEY, db, "http://testserver", "dev-claims-system", http=empty_control)
    response = TestClient(app).post("/tasks/withdraw", json={}, headers={"X-Demo-User": "maya"})
    assert response.status_code == 502
