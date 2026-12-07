"""POST /oauth/token: the three exchanges (CONTRACTS 3a/3b/3c) and every rejection."""

import httpx
import jwt

from tests.control.helpers import acme_bundle, assert_oauth_error
from warpy.control.store import WRITE_LOCK
from warpy.core.bundle import AccessRequest, AccessResult, PolicyBundle
from warpy.core.claims import GrantClaims
from warpy.core.scope import Scope
from warpy.core.tokens import TOKEN_TYPE_TASK_ASSERTION, TYP_GRANT, verify_jwt


def grant_claims(control, token: str) -> GrantClaims:
    jwks = control.client.get("/.well-known/jwks.json").json()
    assert jwt.get_unverified_header(token)["typ"] == TYP_GRANT
    return GrantClaims.model_validate(verify_jwt(token, jwks, typ=TYP_GRANT, audience="warpy-gateway"))


# --- happy paths -------------------------------------------------------------------


def test_root_grant_from_task_assertion(control):
    body = control.task_grant()
    assert body["issued_token_type"] == "urn:warpy:token-type:grant"
    assert body["token_type"] == "Bearer"
    assert 3590 <= body["expires_in"] <= 3600
    claims = grant_claims(control, body["access_token"])
    assert claims.sub == "maya" and claims.tenant == "acme"
    assert claims.grant_id == body["grant_id"] == claims.root_grant_id
    assert claims.act.sub == "dep-claims-assistant" and claims.act.run == body["run_id"]
    assert claims.purpose == "claim-review" and claims.purpose_version == 3
    assert claims.scope.resources == ["case:C-184"]
    assert claims.scope.recipients == ["agent", "adjuster-inbox"]
    assert claims.scope.can_delegate is True and claims.scope.max_depth == 2

    grant = control.get(f"/v1/grants/{body['grant_id']}")
    assert grant["status"] == "active" and grant["depth"] == 0 and grant["parent_id"] is None
    types = [e["type"] for e in control.events()]
    assert types[-2:] == ["run.updated", "grant.issued"]


def test_task_recipients_are_limited_to_the_purpose_plus_agent(control):
    body = control.task_grant(recipients=["adjuster-inbox", "evil@example.com"])
    assert grant_claims(control, body["access_token"]).scope.recipients == ["adjuster-inbox", "agent"]


def test_deployment_without_delegate_policy_gets_no_delegation(control):
    control.post("/v1/principals", {"id": "maya", "tenant": "acme", "groups": ["claims-adjusters"]})
    body = control.task_grant(deployment="dep-nightly-report")
    assert grant_claims(control, body["access_token"]).scope.can_delegate is False


def test_narrower_requested_scope_is_honoured(control):
    requested = Scope(tools=["claims/get_claim"], resources=["case:C-184"], recipients=["agent"])
    body = control.task_grant(scope=requested)
    assert grant_claims(control, body["access_token"]).scope == requested


def test_root_grant_under_mandate(control):
    response = control.mandate_grant()
    assert response.status_code == 200, response.text
    claims = grant_claims(control, response.json()["access_token"])
    assert claims.sub == "mandate:mdt-nightly-quality" and claims.mandate_id == "mdt-nightly-quality"
    assert claims.purpose == "quality-sampling" and claims.purpose_version == 1
    assert claims.scope.resources == ["case:*"]
    assert 890 <= response.json()["expires_in"] <= 900


def test_delegated_child_grant(control):
    parent = control.task_grant()
    child = control.child_grant(parent["access_token"])
    claims = grant_claims(control, child["access_token"])
    assert claims.parent_grant_id == parent["grant_id"] and claims.root_grant_id == parent["grant_id"]
    assert claims.sub == "maya"
    assert claims.act.sub == "dep-doc-specialist" and claims.act.run == child["run_id"]
    assert claims.act.act.sub == "dep-claims-assistant" and claims.act.act.run == parent["run_id"]
    assert claims.scope.max_depth == 1
    assert claims.exp <= grant_claims(control, parent["access_token"]).exp
    runs = {r["run_id"]: r for r in control.get("/v1/runs", tenant="acme")}
    assert runs[child["run_id"]]["parent_run_id"] == parent["run_id"]
    assert control.get(f"/v1/grants/{child['grant_id']}")["depth"] == 1


def test_bind_existing_unbound_run(control):
    run_id = "run_preregistered"
    response = control.client.post(
        "/v1/runtime-events",
        json={"run_id": run_id, "type": "started"},
        headers={"Authorization": f"Bearer {control.actor_assertion('dep-claims-assistant')}"},
    )
    assert response.status_code == 200, response.text
    response = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant", run_id=run_id)
    assert response.status_code == 200, response.text
    assert response.json()["run_id"] == run_id


# --- 3a rejections -----------------------------------------------------------------


def test_untrusted_issuer_is_rejected(control):
    response = control.exchange(
        control.task_assertion(issuer="rogue-system"), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant"
    )
    assert_oauth_error(response, "invalid_grant", "not trusted")


def test_wrong_purpose_version_is_rejected(control):
    response = control.exchange(control.task_assertion(purpose_version=2), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant")
    assert_oauth_error(response, "invalid_grant", "claim-review@2")


def test_issuer_not_trusted_by_purpose_is_rejected(control):
    response = control.exchange(
        control.task_assertion(purpose="quality-sampling", purpose_version=1), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant"
    )
    assert_oauth_error(response, "invalid_grant", "may not bind")


def test_retired_purpose_is_rejected(control):
    control.activate(acme_bundle(version="v2", claim_review_version=4))
    response = control.exchange(control.task_assertion(purpose_version=3), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant")
    assert_oauth_error(response, "invalid_grant", "retired")


def test_disabled_subject_is_rejected(control):
    control.post("/v1/principals", {"id": "maya", "tenant": "acme", "status": "disabled"})
    response = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant")
    assert_oauth_error(response, "invalid_grant", "maya")


def test_suspended_deployment_is_rejected(control):
    control.post("/v1/deployments/dep-claims-assistant/suspend")
    response = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant")
    assert_oauth_error(response, "unauthorized_client", "suspended")


def test_replayed_task_assertion_jti_is_rejected(control):
    token = control.task_assertion(jti="jti_once")
    assert control.exchange(token, TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant").status_code == 200
    response = control.exchange(token, TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant")
    assert_oauth_error(response, "invalid_grant", "replay")


def test_replayed_actor_assertion_is_rejected(control):
    actor = control.actor_assertion("dep-claims-assistant")
    first = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant", actor_token=actor)
    assert first.status_code == 200
    second = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant", actor_token=actor)
    assert_oauth_error(second, "unauthorized_client", "replay")


def test_actor_assertion_living_too_long_is_rejected(control):
    actor = control.actor_assertion("dep-claims-assistant", lifetime=3600)
    response = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant", actor_token=actor)
    assert_oauth_error(response, "unauthorized_client", "300")


def test_run_already_bound_is_rejected_no_pooling(control):
    first = control.task_grant()
    response = control.exchange(
        control.task_assertion(sub="dev", resources=["case:C-200"]),
        TOKEN_TYPE_TASK_ASSERTION,
        "dep-claims-assistant",
        run_id=first["run_id"],
    )
    assert_oauth_error(response, "invalid_request", "already holds a grant")


def test_cross_tenant_task_assertion_is_rejected(control):
    response = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-globex-bot")
    assert_oauth_error(response, "invalid_grant")


def test_broader_requested_root_scope_is_rejected(control):
    response = control.exchange(
        control.task_assertion(),
        TOKEN_TYPE_TASK_ASSERTION,
        "dep-claims-assistant",
        scope=Scope(tools=["claims/get_claim"], resources=["case:*"], recipients=["agent"]),
    )
    assert_oauth_error(response, "invalid_scope", "case:*")


def test_bad_grant_type_and_missing_fields(control):
    assert_oauth_error(control.client.post("/oauth/token", data={"grant_type": "password"}), "invalid_request")
    response = control.client.post(
        "/oauth/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": "x"}
    )
    assert_oauth_error(response, "invalid_request")


# --- 3b rejections -----------------------------------------------------------------


def test_mandate_held_by_another_deployment_is_rejected(control):
    assert_oauth_error(control.mandate_grant(deployment="dep-claims-assistant"), "unauthorized_client")


def test_suspended_mandate_is_rejected(control):
    control.post("/v1/mandates/mdt-nightly-quality/suspend")
    assert_oauth_error(control.mandate_grant(), "invalid_grant", "suspended")


def test_past_mandate_review_date_rejects_new_grants(control) -> None:
    bundle = acme_bundle(version="v2")
    bundle["mandates"]["mdt-nightly-quality"]["review_date"] = "2020-01-01"
    control.activate(bundle)

    assert_oauth_error(control.mandate_grant(), "invalid_grant", "past its review date")


def test_disabling_mandate_sponsor_revokes_grants(control) -> None:
    grant = control.mandate_grant().json()
    control.post("/v1/principals", {"id": "sam", "tenant": "acme", "status": "disabled"})

    assert control.get(f"/v1/grants/{grant['grant_id']}")["status"] == "revoked"
    assert_oauth_error(control.mandate_grant(), "invalid_grant", "suspended")


# --- 3c rejections -----------------------------------------------------------------


def test_cross_tenant_delegation_is_rejected(control):
    parent = control.task_grant()
    assert_oauth_error(control.delegate(parent["access_token"], "dep-globex-bot"), "invalid_grant", "cross-tenant")


def test_broader_child_scope_is_rejected(control):
    parent = control.task_grant()
    broader = Scope(tools=["claims/get_claim"], resources=["case:C-185"], recipients=["agent"])
    assert_oauth_error(control.delegate(parent["access_token"], scope=broader), "invalid_scope", "case:C-185")


def test_delegation_not_allowed_by_policy_is_rejected(control):
    parent = control.task_grant()
    assert_oauth_error(control.delegate(parent["access_token"], "dep-nightly-report"), "unauthorized_client", "may not delegate")


def test_delegation_without_ranger_is_denied(control) -> None:
    parent = control.task_grant()
    control.app.state.ranger_client = None

    assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client", "Ranger PDP is not configured")
    assert len(control.get("/v1/grants", tenant="acme")) == 1


def test_ranger_outage_denies_delegation(control, monkeypatch) -> None:
    parent = control.task_grant()

    def unavailable(bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        raise httpx.ConnectError("Ranger unavailable")

    monkeypatch.setattr(control.app.state.ranger_client, "authorize", unavailable)
    assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client", "Ranger PDP is unavailable")
    assert len(control.get("/v1/grants", tenant="acme")) == 1


def test_delegate_revalidates_parent_after_ranger_call(control, monkeypatch) -> None:
    parent = control.task_grant()

    def allow_after_revocation(bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        # The operator must be able to commit a revocation while Ranger responds.
        assert WRITE_LOCK.acquire(blocking=False)
        WRITE_LOCK.release()
        control.post(f"/v1/grants/{parent['grant_id']}/revoke", {"reason": "test"})
        return [AccessResult(allowed=True, reason="fixture allow")]

    monkeypatch.setattr(control.app.state.ranger_client, "authorize", allow_after_revocation)
    assert_oauth_error(control.delegate(parent["access_token"]), "invalid_grant", "revoked")
    assert len(control.get("/v1/grants", tenant="acme")) == 1


def test_delegate_rechecks_bundle_after_ranger_call(control, monkeypatch) -> None:
    parent = control.task_grant()

    def allow_after_policy_change(bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        assert WRITE_LOCK.acquire(blocking=False)
        WRITE_LOCK.release()
        control.activate(acme_bundle(version="v2"))
        return [AccessResult(allowed=True, reason="fixture allow")]

    monkeypatch.setattr(control.app.state.ranger_client, "authorize", allow_after_policy_change)
    assert_oauth_error(control.delegate(parent["access_token"]), "unauthorized_client", "policy changed")
    assert len(control.get("/v1/grants", tenant="acme")) == 1


def test_depth_cap_is_enforced(control):
    control.activate(acme_bundle(version="v2", max_depth=1))
    parent = control.task_grant()
    child = control.child_grant(parent["access_token"])
    assert_oauth_error(control.delegate(child["access_token"], "dep-reader"), "invalid_grant", "depth")


def test_children_cap_is_enforced(control):
    scope = Scope(
        tools=["claims/get_claim"], resources=["case:C-184"], recipients=["agent"], can_delegate=True, max_depth=2, max_children=1
    )
    parent = control.task_grant(scope=scope)
    control.child_grant(parent["access_token"])
    assert_oauth_error(control.delegate(parent["access_token"], "dep-reader"), "invalid_grant", "children")


def test_active_descendants_cap_is_enforced(control):
    control.activate(acme_bundle(version="v2", max_active_descendants=1))
    parent = control.task_grant()
    control.child_grant(parent["access_token"])
    assert_oauth_error(control.delegate(parent["access_token"], "dep-reader"), "invalid_grant", "descendants")


def test_revoked_parent_cannot_delegate(control):
    parent = control.task_grant()
    control.post(f"/v1/grants/{parent['grant_id']}/revoke", {"reason": "test"})
    assert_oauth_error(control.delegate(parent["access_token"]), "invalid_grant", "revoked")


def test_forged_parent_token_is_rejected(control):
    assert_oauth_error(control.delegate("not-a-jwt"), "invalid_grant")
