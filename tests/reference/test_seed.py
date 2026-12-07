"""Seed data: the claims DB contents and the control registrations (against a fake control)."""

import sqlite3

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warpy.reference.claims import seed


def test_claims_db_holds_the_reference_cases(tmp_path) -> None:
    db = tmp_path / "claims.db"
    seed.seed_claims_db(db)
    seed.seed_claims_db(db)  # idempotent
    conn = sqlite3.connect(db)
    cases = dict(conn.execute("SELECT case_id, claimant_name FROM claims").fetchall())
    assert set(cases) == {"C-184", "C-185", "C-200", "C-201"}
    assert cases["C-184"] == "Ana Ruiz"
    assignments = dict(conn.execute("SELECT case_id, assignee FROM assignments").fetchall())
    assert assignments == {"C-184": "maya", "C-185": "maya", "C-200": "dev", "C-201": None}
    per_case = dict(conn.execute("SELECT case_id, COUNT(*) FROM attachments GROUP BY case_id").fetchall())
    assert per_case == {"C-184": 2, "C-185": 2, "C-200": 2, "C-201": 1}
    columns = [r[1] for r in conn.execute("PRAGMA table_info(claims)")]
    assert columns == ["case_id", "claimant_name", "claimant_phone", "claimant_email", "policy_number", "amount", "status", "description"]
    assert conn.execute("SELECT COUNT(*) FROM sent_messages").fetchone()[0] == 0


def test_nightly_mandate_in_governance_covers_three_of_the_four_seeded_cases() -> None:
    from warpy.ranger.compiler import compile_bundle, load_governance
    from warpy.stack import GOVERNANCE_PATH

    bundle = compile_bundle(load_governance(GOVERNANCE_PATH), version="test-v1")
    mandate = bundle.mandates["mdt-nightly-quality"]
    seeded_cases = {claim["case_id"] for claim in seed.CLAIMS}
    assert seeded_cases == {"C-184", "C-185", "C-200", "C-201"}
    assert mandate.scope.resources == ["case:C-184", "case:C-185", "case:C-200"]
    assert "case:C-201" not in mandate.scope.resources
    assert seed.ASSIGNMENTS["C-201"] is None


def test_keys_cover_every_deployment_boundary_and_issuer() -> None:
    keys = seed.Keys.generate()
    assert set(keys.deployments) == {"dep-claims-assistant", "dep-doc-specialist", "dep-claim-reader", "dep-globex-bot"}
    assert set(keys.boundaries) == {"gateway-1", "claims-data-1"}
    assert keys.claims_system_jwks()["keys"][0]["kid"] == "claims-system"
    assert len(set(keys.deployments.values())) == 4  # all distinct


def _fake_control(fail_path: str | None = None) -> tuple[FastAPI, list]:
    app = FastAPI()
    calls: list = []

    @app.post("/{path:path}")
    async def anything(path: str, request: Request):
        calls.append(("/" + path, await request.json(), request.headers.get("authorization")))
        if fail_path and "/" + path == fail_path:
            from fastapi.responses import JSONResponse

            return JSONResponse({"detail": "nope"}, status_code=403)
        return {"ok": True}

    return app, calls


def test_seed_control_registers_everything() -> None:
    app, calls = _fake_control()
    keys = seed.Keys.generate()
    seed.seed_control("http://testserver", "dev-responder", keys, gateway_url="http://gw", data_service_url="http://data", http=TestClient(app))
    assert all(auth == "Bearer dev-responder" for _, _, auth in calls)
    by_path: dict = {}
    for path, body, _ in calls:
        by_path.setdefault(path, []).append(body)
    assert [b["id"] for b in by_path["/v1/tenants"]] == ["acme", "globex"]
    people = {b["id"]: b for b in by_path["/v1/principals"]}
    assert people["maya"]["groups"] == ["claims-adjusters", "claims-quality"] and people["sam"]["groups"] == ["claims-quality"]
    assert people["gina"]["tenant"] == "globex"
    deployments = {b["id"]: b for b in by_path["/v1/deployments"]}
    assert deployments["dep-claims-assistant"]["version_id"] == "claims-assistant@1"
    assert deployments["dep-claims-assistant"]["jwk"]["kid"] == "dep-claims-assistant"
    assert by_path["/v1/agents/doc-specialist/versions"][0]["id"] == "doc-specialist@1"
    assert by_path["/v1/issuers"][0]["id"] == "claims-system"
    assert {b["id"]: b["kind"] for b in by_path["/v1/boundaries"]} == {"gateway-1": "gateway", "claims-data-1": "data"}
    routes = {b["id"]: b for b in by_path["/v1/routes"]}
    assert routes["gateway:claims-mcp"]["coverage"] == "enforced"
    assert routes["direct:claims-shared-key"]["target"] == "http://data/legacy/claims/C-184"
    assert routes["direct:claims-shared-key"]["credential"] == "claims-shared-key"


def test_seed_control_fails_loudly() -> None:
    app, _ = _fake_control(fail_path="/v1/issuers")
    with pytest.raises(seed.SeedError, match="/v1/issuers"):
        seed.seed_control("http://testserver", "dev-responder", seed.Keys.generate(), http=TestClient(app))
