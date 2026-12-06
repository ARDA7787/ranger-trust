"""Operator role checks, registry endpoints, discovery (deployments, runtime events, sightings, routes)."""

import pytest

from warpy.core.tokens import generate_private_key_pem, public_jwk


@pytest.mark.parametrize(
    "method, path, body, allowed_role",
    [
        ("post", "/v1/tenants", {"id": "t2"}, "responder"),
        ("post", "/v1/grants/grt_x/revoke", {"reason": "x"}, "responder"),
        ("post", "/v1/approvals", {"tenant": "acme", "op_hash": "h"}, "approver"),
        ("post", "/v1/policy-bundles/acme/v1/rollback", None, "approver"),
        ("post", "/v1/evidence/checkpoints", None, "responder"),
    ],
)
def test_write_endpoints_need_their_exact_role(control, method, path, body, allowed_role):
    for role in ("viewer", "author", "approver", "responder"):
        response = getattr(control.client, method)(path, json=body, headers=control.headers(role))
        if role == allowed_role:
            assert response.status_code != 403, (role, response.text)
        else:
            assert response.status_code == 403, (role, response.text)


def test_every_role_can_read_and_unknown_tokens_cannot(control):
    for role in ("viewer", "author", "approver", "responder"):
        assert control.client.get("/v1/grants", headers=control.headers(role)).status_code == 200
    assert control.client.get("/v1/grants").status_code == 401
    assert control.client.get("/v1/grants", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_author_can_propose_but_responder_cannot(control):
    from tests.control.helpers import acme_bundle

    control.post("/v1/policy-bundles", {"bundle": acme_bundle(version="v5")}, role="responder", expect=403)
    control.post("/v1/policy-bundles", {"bundle": acme_bundle(version="v5")}, role="author")


def test_registry_validation(control):
    jwk = public_jwk(generate_private_key_pem(), "k")
    control.post("/v1/principals", {"id": "x", "tenant": "nowhere"}, expect=404)
    control.post("/v1/principals", {"id": "maya", "tenant": "globex"}, expect=409)
    bad = {"id": "dep-x", "tenant": "acme", "agent_id": "claims-assistant", "version_id": "missing@1", "jwk": jwk}
    control.post("/v1/deployments", bad, expect=404)
    private = {**jwk, "d": "secret"}
    good = {**bad, "version_id": "claims-assistant@1"}
    control.post("/v1/deployments", {**good, "jwk": private}, expect=400)
    control.post("/v1/deployments", good)


def test_reregistering_a_deployment_keeps_it_suspended(control):
    control.post("/v1/deployments/dep-reader/suspend")
    jwk = public_jwk(control.key("dep-reader"), "dep-reader")
    state = control.post(
        "/v1/deployments", {"id": "dep-reader", "tenant": "acme", "agent_id": "reader", "version_id": "reader@1", "jwk": jwk}
    )
    assert state["status"] == "suspended"


def test_boundaries_jwks_uses_boundary_ids_as_kid(control):
    keys = control.client.get("/v1/boundaries/jwks").json()["keys"]
    assert {k["kid"] for k in keys} == {"gateway-1", "claims-data-1"}
    assert {b["id"] for b in control.get("/v1/boundaries")} == {"gateway-1", "claims-data-1"}


def test_deployments_list_shows_discovery_fields(control):
    grant = control.task_grant()
    deployments = {d["deployment_id"]: d for d in control.get("/v1/deployments", tenant="acme")}
    assistant = deployments["dep-claims-assistant"]
    assert assistant["active_runs"] == 1 and assistant["idle"] is False and assistant["last_seen"] is not None
    assert deployments["dep-reader"]["idle"] is True and deployments["dep-reader"]["last_seen"] is None
    assert "dep-globex-bot" not in deployments

    finished = control.client.post(
        "/v1/runtime-events",
        json={"run_id": grant["run_id"], "type": "finished"},
        headers={"Authorization": f"Bearer {control.actor_assertion('dep-claims-assistant')}"},
    )
    assert finished.status_code == 200 and finished.json()["status"] == "finished"
    assert control.events()[-1]["type"] == "run.updated"
    deployments = {d["deployment_id"]: d for d in control.get("/v1/deployments", tenant="acme")}
    assert deployments["dep-claims-assistant"]["idle"] is True


def test_runtime_events_are_authenticated_and_scoped_to_the_deployment(control):
    grant = control.task_grant()
    assert control.client.post("/v1/runtime-events", json={"run_id": grant["run_id"], "type": "checkpoint"}).status_code == 401
    other = control.client.post(
        "/v1/runtime-events",
        json={"run_id": grant["run_id"], "type": "checkpoint"},
        headers={"Authorization": f"Bearer {control.actor_assertion('dep-reader')}"},
    )
    assert other.status_code == 403
    unknown = control.client.post(
        "/v1/runtime-events",
        json={"run_id": "run_unknown", "type": "finished"},
        headers={"Authorization": f"Bearer {control.actor_assertion('dep-reader')}"},
    )
    assert unknown.status_code == 404


def test_sightings_and_routes(control):
    response = control.client.post(
        "/v1/sightings",
        json={"tenant": "acme", "source": "gateway-1", "kind": "invalid_token", "detail": {"ip": "10.0.0.9"}},
        headers=control.boundary_headers(),
    )
    assert response.status_code == 200
    sightings = control.get("/v1/sightings", tenant="acme")
    assert sightings[0]["kind"] == "invalid_token" and sightings[0]["boundary_id"] == "gateway-1"
    assert control.get("/v1/sightings", tenant="globex") == []

    route = {
        "id": "legacy-claims-api",
        "tenant": "acme",
        "kind": "direct",
        "target": "claims-data",
        "credential": "shared-api-key",
        "coverage": "unknown",
        "evidence": "",
    }
    control.post("/v1/routes", route)
    control.post("/v1/routes", {**route, "coverage": "bogus"}, expect=422)
    assert control.get("/v1/routes", tenant="acme") == [route]
