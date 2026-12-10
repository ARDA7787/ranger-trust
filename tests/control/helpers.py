"""Test helpers for warpy-control: a seeded control plane, keys and signed assertions.

``Harness`` starts control on a tmp_path SQLite file and seeds a small version of
the reference scenario (tenants acme + globex, people, deployments, the claims
issuer, a gateway boundary, and an approved bundle). Tests then exchange tokens
and call the API through ``harness.client`` (FastAPI TestClient).
"""

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from warpy.control.app import create_app
from warpy.control.settings import ControlSettings, dev_operator_tokens
from warpy.core import ids
from warpy.core.bundle import AccessRequest, AccessResult, GrantDefaults, MandateDef, Policy, PolicyBundle, PurposeDef
from warpy.core.claims import ActorAssertion, BoundaryAssertion, TaskAssertion
from warpy.core.scope import Scope
from warpy.core.tokens import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_GRANT,
    TOKEN_TYPE_JWT,
    TOKEN_TYPE_MANDATE,
    TOKEN_TYPE_TASK_ASSERTION,
    TYP_ACTOR,
    TYP_BOUNDARY,
    TYP_TASK_ASSERTION,
    generate_private_key_pem,
    make_jwks,
    public_jwk,
    sign_jwt,
)

ROLE_TOKENS = {
    "author": "dev-author",
    "approver": "dev-approver",
    "responder": "dev-responder",
    "viewer": "dev-viewer",
}

DEPLOYMENTS = {
    # deployment -> (tenant, agent)
    "dep-claims-assistant": ("acme", "claims-assistant"),
    "dep-doc-specialist": ("acme", "doc-specialist"),
    "dep-reader": ("acme", "reader"),
    "dep-nightly-report": ("acme", "nightly-report"),
    "dep-globex-bot": ("globex", "globex-bot"),
}


def acme_bundle(version: str = "v1", claim_review_version: int = 3, quality: bool = True, **defaults: int) -> dict:
    """A small hand-written bundle for tenant acme (no dependency on the ranger compiler)."""
    purposes = {
        "claim-review": PurposeDef(
            name="claim-review",
            version=claim_review_version,
            trusted_issuers=["claims-system"],
            tools=["claims/get_claim", "claims/read_documents", "claims/send_summary"],
            destinations=["agent", "adjuster-inbox"],
        )
    }
    mandates = {}
    if quality:
        purposes["quality-sampling"] = PurposeDef(
            name="quality-sampling",
            version=1,
            trusted_issuers=["warpy-mandates"],
            tools=["claims/get_claim"],
            destinations=["agent", "quality-report"],
        )
        mandates["mdt-nightly-quality"] = MandateDef(
            id="mdt-nightly-quality",
            sponsor="sam",
            department="claims-quality",
            purpose="quality-sampling",
            deployment="dep-nightly-report",
            scope=Scope(tools=["claims/get_claim"], resources=["case:*"], recipients=["agent", "quality-report"]),
            review_date=(datetime.now(UTC).date() + timedelta(days=30)).isoformat(),
        )
    policies = [
        Policy(
            id="p-delegate",
            name="assistant-and-specialist-delegate",
            service="agent-tools",
            resources={"tenant": ["acme"], "server": ["*"], "tool": ["*"]},
            users=["dep-claims-assistant", "dep-doc-specialist"],
            access=["delegate"],
            conditions={"target_deployment": ["dep-doc-specialist", "dep-reader"]},
        )
    ]
    bundle = PolicyBundle(
        tenant="acme",
        version=version,
        grant_defaults=GrantDefaults(**defaults),
        purposes=purposes,
        policies=policies,
        mandates=mandates,
    )
    return bundle.model_dump(mode="json")


class RangerResponses:
    """Fixed Ranger responses for the seeded delegation endpoints."""

    decisions = {
        ("dep-claims-assistant", "dep-doc-specialist"),
        ("dep-claims-assistant", "dep-reader"),
        ("dep-doc-specialist", "dep-reader"),
    }

    def authorize(self, bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        assert len(requests) == 1
        request = requests[0]
        assert request.service == "agent-tools" and request.access == "delegate"
        assert request.resource == {"tenant": bundle.tenant, "server": "*", "tool": "*"}
        allowed = (request.user, request.context["target_deployment"]) in self.decisions
        return [AccessResult(allowed=allowed, reason="fixture result", origin="allowed" if allowed else "policy_denied")]


class Harness:
    """A seeded warpy-control on a tmp_path SQLite database."""

    def __init__(self, tmp_path: Path, heartbeat_seconds: float = 1.0) -> None:
        self.settings = ControlSettings(
            database_url=f"sqlite:///{tmp_path}/control.db",
            operator_tokens=dev_operator_tokens(),
            heartbeat_seconds=heartbeat_seconds,
        )
        self.app = create_app(self.settings, ranger_client=RangerResponses())
        self.client = TestClient(self.app)
        self.keys: dict[str, str] = {}

    # --- HTTP helpers -------------------------------------------------------

    def headers(self, role: str) -> dict:
        return {"Authorization": f"Bearer {ROLE_TOKENS[role]}"}

    def post(self, path: str, json: dict | None = None, role: str = "responder", expect: int = 200) -> dict:
        response = self.client.post(path, json=json, headers=self.headers(role))
        assert response.status_code == expect, response.text
        return response.json()

    def get(self, path: str, role: str = "viewer", expect: int = 200, **params) -> dict | list:
        response = self.client.get(path, params=params, headers=self.headers(role))
        assert response.status_code == expect, response.text
        return response.json()

    def boundary_headers(self, boundary_id: str = "gateway-1") -> dict:
        return {"Authorization": f"Bearer {self.boundary_assertion(boundary_id)}"}

    def events(self, since: int = 0) -> list[dict]:
        response = self.client.get("/v1/changes", params={"since": since}, headers=self.boundary_headers())
        assert response.status_code == 200, response.text
        return response.json()["events"]

    # --- seeding ---------------------------------------------------------------

    def key(self, name: str) -> str:
        if name not in self.keys:
            self.keys[name] = generate_private_key_pem()
        return self.keys[name]

    def seed(self, bundle: dict | None = None) -> "Harness":
        for tenant in ("acme", "globex"):
            self.post("/v1/tenants", {"id": tenant})
        for principal, tenant, groups in [
            ("maya", "acme", ["claims-adjusters"]),
            ("dev", "acme", ["claims-adjusters"]),
            ("sam", "acme", ["claims-quality"]),
            ("gina", "globex", []),
        ]:
            self.post("/v1/principals", {"id": principal, "tenant": tenant, "kind": "person", "groups": groups})
        for deployment, (tenant, agent) in DEPLOYMENTS.items():
            self.post("/v1/agents", {"id": agent, "tenant": tenant, "name": agent, "owner": "platform"})
            self.post(f"/v1/agents/{agent}/versions", {"id": f"{agent}@1", "digest": "sha256:abc"})
            jwk = public_jwk(self.key(deployment), deployment)
            self.post(
                "/v1/deployments",
                {"id": deployment, "tenant": tenant, "agent_id": agent, "version_id": f"{agent}@1", "jwk": jwk},
            )
        issuer_jwks = make_jwks(public_jwk(self.key("claims-system"), "claims-1"))
        self.post("/v1/issuers", {"id": "claims-system", "tenant": "acme", "jwks": issuer_jwks})
        for boundary_id, kind in [("gateway-1", "gateway"), ("claims-data-1", "data")]:
            self.post("/v1/boundaries", {"id": boundary_id, "kind": kind, "jwk": public_jwk(self.key(boundary_id), boundary_id)})
        self.activate(bundle or acme_bundle())
        return self

    def activate(self, bundle: dict) -> dict:
        tenant, version = bundle["tenant"], bundle["version"]
        self.post("/v1/policy-bundles", {"bundle": bundle}, role="author")
        self.post(f"/v1/policy-bundles/{tenant}/{version}/approve", role="approver")
        return self.publish(tenant, version)

    def publish(self, tenant: str, version: str) -> dict:
        self.post(f"/v1/policy-bundles/{tenant}/pause", role="approver")
        return self.post(
            f"/v1/policy-bundles/{tenant}/{version}/activate",
            {"ranger_policy_versions": {"11": 1, "12": 1, "13": 1}},
            role="approver",
        )

    def rollback(self, version: str, tenant: str = "acme") -> dict:
        self.post(f"/v1/policy-bundles/{tenant}/{version}/rollback", role="approver")
        return self.publish(tenant, version)

    # --- assertions --------------------------------------------------------------

    def actor_assertion(self, deployment: str, tenant: str | None = None, lifetime: int = 60) -> str:
        now = int(time.time())
        claims = ActorAssertion(
            iss=deployment,
            sub=deployment,
            tenant=tenant or DEPLOYMENTS[deployment][0],
            iat=now,
            exp=now + lifetime,
            jti=ids.new_id(ids.TOKEN),
        )
        return sign_jwt(claims.model_dump(), self.key(deployment), deployment, TYP_ACTOR)

    def boundary_assertion(self, boundary_id: str, jti: str | None = None) -> str:
        now = int(time.time())
        claims = BoundaryAssertion(iss=boundary_id, sub=boundary_id, iat=now, exp=now + 60, jti=jti or ids.new_id(ids.TOKEN))
        return sign_jwt(claims.model_dump(), self.key(boundary_id), boundary_id, TYP_BOUNDARY)

    def task_assertion(
        self,
        sub: str = "maya",
        resources: list[str] | None = None,
        purpose: str = "claim-review",
        purpose_version: int = 3,
        tenant: str = "acme",
        issuer: str = "claims-system",
        jti: str | None = None,
        recipients: list[str] | None = None,
    ) -> str:
        now = int(time.time())
        claims = TaskAssertion(
            iss=issuer,
            sub=sub,
            tenant=tenant,
            purpose=purpose,
            purpose_version=purpose_version,
            resources=resources or ["case:C-184"],
            recipients=recipients or [],
            iat=now,
            exp=now + 120,
            jti=jti or ids.new_id(ids.TOKEN),
        )
        return sign_jwt(claims.model_dump(), self.key(issuer), "claims-1", TYP_TASK_ASSERTION)

    # --- token exchange ----------------------------------------------------------

    def exchange(
        self,
        subject_token: str,
        subject_token_type: str,
        deployment: str,
        scope: Scope | None = None,
        run_id: str | None = None,
        actor_token: str | None = None,
    ):
        form = {
            "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
            "actor_token": actor_token or self.actor_assertion(deployment),
            "actor_token_type": TOKEN_TYPE_JWT,
        }
        if scope is not None:
            form["scope"] = scope.model_dump_json()
        if run_id is not None:
            form["run_id"] = run_id
        return self.client.post("/oauth/token", data=form)

    def task_grant(self, deployment: str = "dep-claims-assistant", scope: Scope | None = None, **task) -> dict:
        response = self.exchange(self.task_assertion(**task), TOKEN_TYPE_TASK_ASSERTION, deployment, scope=scope)
        assert response.status_code == 200, response.text
        return response.json()

    def globex_grant(self) -> dict:
        bundle = acme_bundle(quality=False)
        bundle.update(tenant="globex", policies=[])
        self.activate(bundle)
        self.post(
            "/v1/issuers",
            {
                "id": "claims-system",
                "tenant": "globex",
                "jwks": make_jwks(public_jwk(self.key("claims-system"), "claims-1")),
            },
        )
        return self.task_grant(deployment="dep-globex-bot", sub="gina", tenant="globex")

    def mandate_grant(self, mandate_id: str = "mdt-nightly-quality", deployment: str = "dep-nightly-report"):
        return self.exchange(mandate_id, TOKEN_TYPE_MANDATE, deployment)

    def delegate(self, parent_token: str, deployment: str = "dep-doc-specialist", scope: Scope | None = None):
        return self.exchange(parent_token, TOKEN_TYPE_GRANT, deployment, scope=scope)

    def child_grant(self, parent_token: str, deployment: str = "dep-doc-specialist", scope: Scope | None = None) -> dict:
        response = self.delegate(parent_token, deployment, scope)
        assert response.status_code == 200, response.text
        return response.json()


def assert_oauth_error(response, error: str, contains: str = "") -> None:
    assert response.status_code == 400, response.text
    body = response.json()
    assert body["error"] == error, body
    assert contains in body["error_description"], body
