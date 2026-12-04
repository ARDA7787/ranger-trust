"""The claims business system: the trusted issuer (``claims-system``) of task assertions.

Why it exists: a prompt can *ask* for a purpose, but only a system that knows the
business facts may *bind* one. This app knows which adjuster is assigned to which
case, so it is the one that vouches "Maya may review C-184 for claim-review@3"
by signing a TaskAssertion. The agent exchanges that assertion at warpy-control
for a grant.

It also lets a user withdraw her own delegation (``POST /tasks/withdraw``): the
app asks warpy-control to revoke that person's claim-review grants, which
cascades to every child grant and is enforced at every boundary.

Authentication of the human: in this dev reference the user is taken from the
``X-Demo-User`` header. In production this endpoint must verify an OIDC ID token
(e.g. from Keycloak) and take the user from its ``sub`` claim instead; nothing
else in the flow changes.
"""

import sqlite3
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from warpy.core import ids
from warpy.core.claims import TaskAssertion
from warpy.core.tokens import TYP_TASK_ASSERTION, make_jwks, public_jwk, sign_jwt

ISSUER_ID = "claims-system"
ASSERTION_SECONDS = 300
# Purposes this system may bind, with the version it vouches for.
PURPOSE_VERSIONS = {"claim-review": 3}


class TaskRequest(BaseModel):
    case_id: str
    purpose: str = "claim-review"


class WithdrawRequest(BaseModel):
    case_id: str | None = None  # None = withdraw every claim-review delegation of this user


def _require_user(user: str | None) -> str:
    # Dev mode only: production verifies an OIDC ID token here (see module docstring).
    if not user:
        raise HTTPException(status_code=401, detail="missing X-Demo-User (dev mode user header)")
    return user


def create_app(
    key_pem: str,
    db_path: str | Path,
    control_url: str,
    operator_token: str,
    tenant: str = "acme",
    http: httpx.Client | None = None,
) -> FastAPI:
    """Build the business-system app. ``operator_token`` is its responder token (``dev-claims-system``)."""
    app = FastAPI(title="claims business system")
    http = http or httpx.Client(timeout=10.0)
    control = control_url.rstrip("/")

    def assignee(case_id: str) -> str | None:
        with sqlite3.connect(db_path) as conn:
            row = conn.execute("SELECT assignee FROM assignments WHERE case_id = ?", (case_id,)).fetchone()
        return row[0] if row else None

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        return make_jwks(public_jwk(key_pem, ISSUER_ID))

    @app.post("/tasks")
    def create_task(body: TaskRequest, x_demo_user: str | None = Header(default=None)) -> dict:
        """Vouch for one task: this user, this purpose, this case. Only for the assigned adjuster."""
        user = _require_user(x_demo_user)
        if body.purpose not in PURPOSE_VERSIONS:
            raise HTTPException(status_code=400, detail=f"claims-system does not bind purpose {body.purpose!r}")
        if assignee(body.case_id) != user:
            raise HTTPException(status_code=403, detail=f"case {body.case_id} is not assigned to {user}")
        now = int(time.time())
        assertion = TaskAssertion(
            iss=ISSUER_ID,
            sub=user,
            tenant=tenant,
            purpose=body.purpose,
            purpose_version=PURPOSE_VERSIONS[body.purpose],
            resources=[f"case:{body.case_id}"],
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
    def withdraw(body: WithdrawRequest, x_demo_user: str | None = Header(default=None)) -> dict:
        """The user withdraws her delegation: revoke her claim-review grants (optionally one case)."""
        user = _require_user(x_demo_user)
        request = {"reason": f"{user} withdrew her delegation", "purpose": "claim-review"}
        if body.case_id:
            request["resource"] = f"case:{body.case_id}"
        try:
            response = http.post(
                f"{control}/v1/subjects/{user}/revoke",
                json=request,
                headers={"Authorization": f"Bearer {operator_token}"},
            )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"warpy-control unreachable: {exc}") from exc
        if response.status_code >= 300:
            raise HTTPException(status_code=502, detail=f"warpy-control refused: {response.status_code} {response.text[:200]}")
        return response.json()

    return app
