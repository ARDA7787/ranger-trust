"""Who is calling warpy-control (CONTRACTS.md section 2).

Three kinds of caller:

    operators    a bearer token mapped to {name, role} in ControlSettings
    deployments  an ActorAssertion JWT signed with the deployment's registered key
    boundaries   a BoundaryAssertion JWT signed with the boundary's registered key

Every assertion must have ``aud = "warpy"``, live at most 300 s, and carry a
``jti`` that was never seen before (stored in ``used_jtis`` until it expires), so
a captured assertion cannot be replayed.

Roles keep duties separate: ``author`` proposes bundles, ``approver`` approves
them, ``responder`` revokes and suspends. Only reading is shared: every role may
do what ``viewer`` may.
"""

import time
from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ValidationError
from sqlalchemy import delete
from sqlalchemy.orm import Session

from warpy.control import db
from warpy.control.store import Store, get_store
from warpy.core.claims import CONTROL_AUDIENCE, MAX_ASSERTION_LIFETIME, ActorAssertion, BoundaryAssertion
from warpy.core.tokens import TYP_ACTOR, TYP_BOUNDARY, TokenError, make_jwks, unverified_claims, verify_jwt


class AuthError(Exception):
    """The caller could not be authenticated (bad, expired, replayed or unknown credential)."""


class OperatorIdentity(BaseModel):
    name: str
    role: str


def bearer_token(request: Request) -> str:
    """Return the bearer token from the Authorization header, or raise 401."""
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(401, "missing bearer token")
    return token.strip()


def require_operator(role: str) -> Callable[[Request], OperatorIdentity]:
    """Dependency factory: the caller must be an operator with ``role`` (any role may read)."""

    def operator(request: Request) -> OperatorIdentity:
        identity = request.app.state.settings.operator_tokens.get(bearer_token(request))
        if identity is None:
            raise HTTPException(401, "unknown operator token")
        if role != "viewer" and identity["role"] != role:
            raise HTTPException(403, f"needs role {role!r}, caller has {identity['role']!r}")
        return OperatorIdentity(name=identity["name"], role=identity["role"])

    return operator


def consume_jti(session: Session, issuer: str, jti: str, expires_at: float) -> None:
    """Record an assertion ID; raise AuthError if it was already used (replay)."""
    key = f"{issuer}|{jti}"
    if session.get(db.UsedJti, key) is not None:
        raise AuthError(f"assertion {jti} was already used (replay)")
    # Expired entries can go: an expired assertion fails its exp check anyway.
    session.execute(delete(db.UsedJti).where(db.UsedJti.expires_at < time.time() - 60))
    session.add(db.UsedJti(key=key, expires_at=expires_at))
    session.flush()


def single_key_jwks(token: str, jwk: dict) -> dict:
    """A JWKS holding the caller's one registered key under whatever ``kid`` the token names.

    Deployments and boundaries register exactly one key, so the kid carries no
    information; this way their tokens verify whatever kid they chose.
    """
    try:
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.PyJWTError as exc:
        raise AuthError(f"malformed assertion: {exc}") from exc
    return make_jwks({**jwk, "kid": kid})


def verify_assertion(
    session: Session, token: str, jwks: dict, typ: str, issuer: str, *, consume: bool = True
) -> dict:
    """Verify a control assertion, reserving its ID only in a write transaction."""
    try:
        claims = verify_jwt(token, jwks, typ=typ, audience=CONTROL_AUDIENCE, issuer=issuer)
    except TokenError as exc:
        raise AuthError(f"invalid assertion: {exc}") from exc
    if claims["exp"] - claims["iat"] > MAX_ASSERTION_LIFETIME:
        raise AuthError(f"assertion lives longer than {MAX_ASSERTION_LIFETIME} s")
    if not claims.get("jti"):
        raise AuthError("assertion has no jti")
    if consume:
        consume_jti(session, issuer, claims["jti"], claims["exp"])
    elif session.get(db.UsedJti, f"{issuer}|{claims['jti']}") is not None:
        raise AuthError(f"assertion {claims['jti']} was already used (replay)")
    return claims


def claimed_issuer(token: str) -> str:
    """Read ``iss`` without verifying, only to find which key to verify with."""
    try:
        issuer = unverified_claims(token).get("iss")
    except TokenError as exc:
        raise AuthError(str(exc)) from exc
    if not isinstance(issuer, str):
        raise AuthError("assertion has no issuer")
    return issuer


def verify_actor(session: Session, token: str, *, consume: bool = True) -> tuple[ActorAssertion, db.Deployment]:
    """Verify a deployment's ActorAssertion. Returns the claims and the deployment row.

    Does not check the deployment status: callers decide whether a suspended
    deployment may do what it asks.
    """
    deployment = session.get(db.Deployment, claimed_issuer(token))
    if deployment is None:
        raise AuthError("unknown deployment")
    claims = verify_assertion(
        session, token, single_key_jwks(token, deployment.jwk), TYP_ACTOR, deployment.id, consume=consume
    )
    try:
        actor = ActorAssertion.model_validate(claims)
    except ValidationError as exc:
        raise AuthError(f"bad actor assertion: {exc}") from exc
    if actor.sub != actor.iss:
        raise AuthError("actor assertion sub must equal iss")
    if actor.tenant != deployment.tenant:
        raise AuthError("actor assertion tenant does not match the deployment")
    return actor, deployment


def verify_boundary(session: Session, token: str) -> db.Boundary:
    """Verify a BoundaryAssertion. Returns the boundary row."""
    boundary = session.get(db.Boundary, claimed_issuer(token))
    if boundary is None:
        raise AuthError("unknown boundary")
    claims = verify_assertion(session, token, single_key_jwks(token, boundary.jwk), TYP_BOUNDARY, boundary.id)
    try:
        assertion = BoundaryAssertion.model_validate(claims)
    except ValidationError as exc:
        raise AuthError(f"bad boundary assertion: {exc}") from exc
    if assertion.sub != assertion.iss:
        raise AuthError("boundary assertion sub must equal iss")
    return boundary


def require_boundary(request: Request, store: Store = Depends(get_store)) -> str:
    """Dependency: the caller is a registered boundary. Returns its boundary ID."""
    token = bearer_token(request)
    try:
        with store.write() as session:  # a write: the jti is recorded
            return verify_boundary(session, token).id
    except AuthError as exc:
        raise HTTPException(401, str(exc)) from exc
