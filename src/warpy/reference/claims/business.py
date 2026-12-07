"""The claims business system: the trusted issuer (``claims-system``) of task assertions.

Why it exists: a prompt can *ask* for a purpose, but only a system that knows the
business facts may *bind* one. This app knows which adjuster is assigned to which
case, so it is the one that vouches "Maya may review C-184 for claim-review@3"
by signing a TaskAssertion. The agent exchanges that assertion at warpy-control
for a grant.

It also lets a user withdraw her own delegation (``POST /tasks/withdraw``): the
app asks warpy-control to revoke that person's claim-review grants, which
cascades to every child grant and is enforced at every boundary.

Human identity comes from a signed Keycloak ID token. The loopback fixture
can explicitly enable a demo header for development without an identity service.
"""

import sqlite3
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx
import jwt
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from warpy.core import ids
from warpy.core.claims import TaskAssertion
from warpy.core.tokens import TYP_TASK_ASSERTION, make_jwks, public_jwk, sign_jwt

ISSUER_ID = "claims-system"
ASSERTION_SECONDS = 300
# Purposes this system may bind, with the version it vouches for.
PURPOSE_VERSIONS = {"claim-review": 3, "quality-sampling": 1}
QUALITY_SAMPLES = {"maya": frozenset({"C-184", "C-185"})}
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
KEYCLOAK_SUBJECTS = {
    "00000000-0000-4000-8000-000000000001": "maya",
    "00000000-0000-4000-8000-000000000002": "dev",
    "00000000-0000-4000-8000-000000000003": "sam",
}


class TaskRequest(BaseModel):
    case_id: str
    purpose: str = "claim-review"


class WithdrawRequest(BaseModel):
    case_id: str | None = None  # None = withdraw every claim-review delegation of this user


class KeycloakIdentity:
    """Authenticate an ID token from one realm and resolve its stable subject."""

    def __init__(self, issuer: str, client_id: str, subjects: dict[str, str]) -> None:
        self.issuer = issuer.rstrip("/")
        parsed = urlsplit(self.issuer)
        secure = parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in LOOPBACK_HOSTS)
        if not secure or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
            raise ValueError("Keycloak issuer must be an HTTPS URL or a loopback HTTP URL")
        self.client_id = client_id
        self.subjects = dict(subjects)
        self.jwks = jwt.PyJWKClient(f"{self.issuer}/protocol/openid-connect/certs", timeout=5)

    def verify(self, authorization: str | None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "missing Keycloak ID token")
        try:
            key = self.jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token, key.key, algorithms=["RS256"], issuer=self.issuer, audience=self.client_id,
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(401, "invalid Keycloak ID token") from exc
        if claims.get("typ") != "ID" or claims.get("azp") != self.client_id:
            raise HTTPException(401, "a Keycloak ID token for this client is required")
        user = self.subjects.get(claims["sub"])
        if user is None:
            raise HTTPException(403, "Keycloak subject has no claims principal")
        return user


def create_app(
    key_pem: str,
    db_path: str | Path,
    control_url: str,
    operator_token: str,
    tenant: str = "acme",
    http: httpx.Client | None = None,
    *,
    keycloak_issuer: str | None = None,
    keycloak_client_id: str = "claims-system",
    keycloak_subjects: dict[str, str] | None = None,
    allow_demo_identity: bool = False,
) -> FastAPI:
    """Build the business-system app. ``operator_token`` is its responder token (``dev-claims-system``)."""
    app = FastAPI(title="claims business system")
    http = http or httpx.Client(timeout=10.0)
    control = control_url.rstrip("/")
    subjects = KEYCLOAK_SUBJECTS if keycloak_subjects is None else keycloak_subjects
    identity = KeycloakIdentity(keycloak_issuer, keycloak_client_id, subjects) if keycloak_issuer else None

    def require_user(request: Request, authorization: str | None, demo_user: str | None) -> str:
        if identity is not None:
            return identity.verify(authorization)
        if allow_demo_identity and request.client and request.client.host in LOOPBACK_HOSTS and demo_user in subjects.values():
            return demo_user
        raise HTTPException(401, "claims identity is required")

    def assignee(case_id: str) -> str | None:
        with sqlite3.connect(db_path) as conn:
            row = conn.execute("SELECT assignee FROM assignments WHERE case_id = ?", (case_id,)).fetchone()
        return row[0] if row else None

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        return make_jwks(public_jwk(key_pem, ISSUER_ID))

    @app.post("/tasks")
    def create_task(
        body: TaskRequest, request: Request,
        authorization: str | None = Header(default=None), x_demo_user: str | None = Header(default=None),
    ) -> dict:
        """Vouch for one assigned review or an explicitly approved quality sample."""
        user = require_user(request, authorization, x_demo_user)
        if body.purpose not in PURPOSE_VERSIONS:
            raise HTTPException(status_code=400, detail=f"claims-system does not bind purpose {body.purpose!r}")
        if body.purpose == "claim-review":
            if assignee(body.case_id) != user:
                raise HTTPException(status_code=403, detail=f"case {body.case_id} is not assigned to {user}")
            recipients = [f"case-workspace:{body.case_id}"]
        else:
            if body.case_id not in QUALITY_SAMPLES.get(user, ()):
                raise HTTPException(status_code=403, detail=f"case {body.case_id} is not approved for quality sampling by {user}")
            recipients = ["agent"]
        now = int(time.time())
        assertion = TaskAssertion(
            iss=ISSUER_ID,
            sub=user,
            tenant=tenant,
            purpose=body.purpose,
            purpose_version=PURPOSE_VERSIONS[body.purpose],
            resources=[f"case:{body.case_id}"],
            recipients=recipients,
            iat=now,
            exp=now + ASSERTION_SECONDS,
            jti=ids.new_id(ids.TOKEN),
        )
        token = sign_jwt(assertion.model_dump(exclude_none=True), key_pem, kid=ISSUER_ID, typ=TYP_TASK_ASSERTION)
        return {
            "task_assertion": token,
            "subject": user,
            "case_id": body.case_id,
            "purpose": body.purpose,
            "purpose_version": assertion.purpose_version,
            "expires_at": assertion.exp,
        }

    @app.post("/tasks/withdraw")
    def withdraw(
        body: WithdrawRequest, request: Request,
        authorization: str | None = Header(default=None), x_demo_user: str | None = Header(default=None),
    ) -> dict:
        """Revoke the caller's claim-review grants, optionally for one case."""
        user = require_user(request, authorization, x_demo_user)
        revocation = {"reason": f"{user} withdrew their delegation", "purpose": "claim-review"}
        if body.case_id:
            revocation["resource"] = f"case:{body.case_id}"
        try:
            response = http.post(
                f"{control}/v1/subjects/{quote(user, safe='')}/revoke",
                json=revocation,
                headers={"Authorization": f"Bearer {operator_token}"},
            )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"warpy-control unreachable: {exc}") from exc
        if response.status_code >= 300:
            raise HTTPException(status_code=502, detail=f"warpy-control refused: {response.status_code} {response.text[:200]}")
        return response.json()

    return app
