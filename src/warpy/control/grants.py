"""Grant issuance: the three RFC 8693 exchanges of CONTRACTS.md section 3.

    3a  task assertion -> root grant   (a business system vouches for a person's task)
    3b  mandate        -> root grant   (sponsor-approved unattended work)
    3c  parent grant   -> child grant  (delegation: only ever narrows)

A grant and its run are written together with their outbox events. Delegation
asks Ranger before opening the write transaction, then rechecks the local
authority so a slow policy call cannot delay revocation.

One grant per run (a unique index on grants.run_id): a run that already holds a
grant can never get a second one, which is what stops two callers from pooling
grants through one run.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING

import httpx
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warpy.control import db, exchange_strikes, states
from warpy.control.auth import AuthError, consume_jti, verify_actor
from warpy.control.outbox import append_event
from warpy.control.settings import ControlSettings
from warpy.control.store import Store
from warpy.core import events, ids
from warpy.core.behavior import BehaviorCandidate, UsageSnapshot, evaluate_candidate, is_qualifying_denial
from warpy.core.bundle import TOOLS_SERVICE, AccessRequest, PolicyBundle
from warpy.core.claims import (
    CONTROL_AUDIENCE,
    CONTROL_ISSUER,
    GATEWAY_AUDIENCE,
    MAX_ASSERTION_LIFETIME,
    Actor,
    ActorAssertion,
    GrantClaims,
    TaskAssertion,
)
from warpy.core.scope import Scope, ScopeError, matches, narrow, subset_problems
from warpy.core.tokens import (
    TYP_GRANT,
    TYP_TASK_ASSERTION,
    TokenError,
    make_jwks,
    public_jwk,
    sign_jwt,
    unverified_claims,
    verify_jwt,
)

if TYPE_CHECKING:
    from warpy.ranger.pdp import RangerPdpClient


INVALID_REQUEST = "invalid_request"
INVALID_GRANT = "invalid_grant"
UNAUTHORIZED_CLIENT = "unauthorized_client"
INVALID_SCOPE = "invalid_scope"

MANDATE_ISSUER = "warpy-mandates"


class ExchangeError(Exception):
    """A token exchange was refused. ``error`` is the RFC 8693 / OAuth error code."""

    def __init__(self, error: str, description: str, *, qualifying: bool = False) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.qualifying = qualifying


@dataclass
class IssuedGrant:
    grant: db.Grant
    token: str
    expires_in: int


def issuer_jwks(settings: ControlSettings) -> dict:
    """Control's own JWKS (verifies grant tokens), served at /.well-known/jwks.json."""
    return make_jwks(public_jwk(settings.issuer_key_pem, settings.issuer_kid))


# --- 3a: root grant from a task assertion --------------------------------------


def issue_from_task_assertion(
    session: Session, settings: ControlSettings, subject_token: str, actor_token: str, scope: str | None, run_id: str | None
) -> IssuedGrant:
    actor, deployment = _verify_actor(session, actor_token)
    task = _verify_task_assertion(session, subject_token, deployment.tenant)
    bundle = _active_bundle(session, deployment.tenant)

    purpose_row = session.get(db.Purpose, (deployment.tenant, task.purpose, task.purpose_version))
    if purpose_row is not None and purpose_row.status != "active":
        raise ExchangeError(INVALID_GRANT, f"purpose {task.purpose}@{task.purpose_version} is {purpose_row.status}")
    purpose = bundle.purposes.get(task.purpose)
    if purpose is None or purpose.version != task.purpose_version or purpose_row is None:
        raise ExchangeError(INVALID_GRANT, f"purpose {task.purpose}@{task.purpose_version} is not in the active bundle")
    if task.iss not in purpose.trusted_issuers:
        raise ExchangeError(INVALID_GRANT, f"issuer {task.iss!r} may not bind purpose {task.purpose!r}")

    principal = session.get(db.Principal, task.sub)
    if principal is None or principal.tenant != deployment.tenant or principal.status != "active":
        raise ExchangeError(INVALID_GRANT, f"subject {task.sub!r} is not an active principal of this tenant")

    recipients = list(purpose.destinations)
    if task.recipients:
        allowed = [r for r in task.recipients if any(matches(p, r) for p in purpose.destinations)]
        recipients = list(dict.fromkeys(allowed + ["agent"]))
    entitled = Scope(
        tools=purpose.tools,
        resources=task.resources,
        recipients=recipients,
        can_delegate=_has_delegation_policy(bundle, deployment.id),
        max_depth=bundle.grant_defaults.max_depth,
        max_children=bundle.grant_defaults.max_children,
    )
    grant_scope = _within(entitled, _parse_scope(scope))

    now = time.time()
    run = _bind_run(session, deployment, run_id, parent_run_id=None)
    return _create_grant(
        session,
        settings,
        tenant=deployment.tenant,
        parent=None,
        subject=task.sub,
        mandate_id=None,
        deployment=deployment,
        run=run,
        purpose=purpose.name,
        purpose_version=purpose.version,
        scope=grant_scope,
        now=now,
        expires_at=now + bundle.grant_defaults.ttl_seconds,
        act=Actor(sub=deployment.id, run=run.id),
    )


# --- 3b: root grant under a mandate --------------------------------------------


def issue_from_mandate(
    session: Session, settings: ControlSettings, mandate_id: str, actor_token: str, scope: str | None, run_id: str | None
) -> IssuedGrant:
    actor, deployment = _verify_actor(session, actor_token)
    mandate = session.get(db.Mandate, mandate_id)
    if mandate is None or mandate.tenant != deployment.tenant:
        raise ExchangeError(INVALID_GRANT, f"unknown mandate {mandate_id!r}")
    if mandate.deployment_id != deployment.id:
        raise ExchangeError(UNAUTHORIZED_CLIENT, f"mandate {mandate_id!r} is not held by deployment {deployment.id!r}")
    if mandate.status != "active":
        raise ExchangeError(INVALID_GRANT, f"mandate {mandate_id!r} is {mandate.status}")

    bundle = _active_bundle(session, deployment.tenant)
    definition = bundle.mandates.get(mandate_id)
    if definition is None or definition.status != "active":
        raise ExchangeError(INVALID_GRANT, f"mandate {mandate_id!r} for purpose {mandate.purpose!r} is not active in the bundle")
    sponsor = session.get(db.Principal, mandate.sponsor)
    if sponsor is None or sponsor.tenant != deployment.tenant or sponsor.kind != "person" or sponsor.status != "active":
        raise ExchangeError(INVALID_GRANT, f"mandate {mandate_id!r} has no active sponsor")
    try:
        review_date = date.fromisoformat(definition.review_date)
    except ValueError as exc:
        raise ExchangeError(INVALID_GRANT, f"mandate {mandate_id!r} has an invalid review date") from exc
    review_at = datetime.combine(review_date, datetime.min.time(), tzinfo=UTC).timestamp()
    now = time.time()
    if review_at <= now:
        raise ExchangeError(INVALID_GRANT, f"mandate {mandate_id!r} is past its review date")

    purpose = bundle.purposes.get(mandate.purpose)
    if purpose is None:
        raise ExchangeError(INVALID_GRANT, f"purpose {mandate.purpose!r} is not in the active bundle")
    purpose_row = session.get(db.Purpose, (deployment.tenant, purpose.name, purpose.version))
    if purpose_row is None or purpose_row.status != "active":
        raise ExchangeError(INVALID_GRANT, f"purpose {purpose.name}@{purpose.version} is not active")
    if MANDATE_ISSUER not in purpose.trusted_issuers:
        raise ExchangeError(INVALID_GRANT, f"purpose {purpose.name!r} does not trust {MANDATE_ISSUER!r}")

    evaluation = evaluate_candidate(
        BehaviorCandidate(
            boundary="control", tenant=deployment.tenant, purpose=purpose.name,
            purpose_version=purpose.version, mandate_id=mandate.id,
        ),
        UsageSnapshot(),
        now,
        bundle=bundle,
    )
    if not evaluation.allowed:
        raise ExchangeError(INVALID_GRANT, evaluation.detail)

    grant_scope = _within(Scope.model_validate(mandate.scope), _parse_scope(scope))
    run = _bind_run(session, deployment, run_id, parent_run_id=None)
    return _create_grant(
        session,
        settings,
        tenant=deployment.tenant,
        parent=None,
        subject=f"mandate:{mandate.id}",
        mandate_id=mandate.id,
        deployment=deployment,
        run=run,
        purpose=purpose.name,
        purpose_version=purpose.version,
        scope=grant_scope,
        now=now,
        expires_at=min(review_at, now + bundle.grant_defaults.mandate_ttl_seconds),
        act=Actor(sub=deployment.id, run=run.id),
    )


# --- 3c: delegated child grant -------------------------------------------------


def issue_delegated(
    store: Store,
    ranger_client: RangerPdpClient | None,
    parent_token: str,
    actor_token: str,
    scope: str | None,
    run_id: str | None,
) -> IssuedGrant:
    """Authorize against Ranger, then persist only if the approved inputs are still current."""
    with store.read() as session:
        _, parent, child_deployment, bundle, request = _delegation_context(
            session, store.settings, parent_token, actor_token, consume_actor=False
        )
        cross_tenant = parent.tenant != child_deployment.tenant

    if cross_tenant:
        denial = ExchangeError(INVALID_GRANT, "cross-tenant delegation is not allowed", qualifying=True)
    else:
        denial = _authorize_delegation(ranger_client, bundle, request)
    if denial is not None and not denial.qualifying:
        raise denial

    with store.write() as session:
        claims, parent, child_deployment, current_bundle, current_request = _delegation_context(
            session, store.settings, parent_token, actor_token, consume_actor=True
        )
        if current_bundle != bundle or current_request != request:
            raise ExchangeError(UNAUTHORIZED_CLIENT, "delegation policy changed during authorization")
        if (parent.tenant != child_deployment.tenant) != cross_tenant:
            raise ExchangeError(INVALID_GRANT, "delegation tenant changed during authorization")

        if denial is None:
            try:
                return _create_child(session, store.settings, claims, parent, child_deployment, current_bundle, scope, run_id)
            except ExchangeError as exc:
                if not exc.qualifying and exc.error != INVALID_SCOPE:
                    raise
                denial = exc
        exchange_strikes.record_denial(session, parent, current_bundle, denial.error, time.time())

    # Leave the write transaction before translating the refusal to OAuth.
    # The consumed actor assertion, strike and any suspension must all survive.
    raise denial


def _authorize_delegation(
    ranger_client: RangerPdpClient | None, bundle: PolicyBundle, request: AccessRequest
) -> ExchangeError | None:
    if ranger_client is None:
        raise ExchangeError(UNAUTHORIZED_CLIENT, "Ranger PDP is not configured for delegation")
    try:
        decisions = ranger_client.authorize(bundle, [request])
    except httpx.HTTPError as exc:
        raise ExchangeError(UNAUTHORIZED_CLIENT, "Ranger PDP is unavailable for delegation") from exc
    if len(decisions) != 1:
        raise ExchangeError(UNAUTHORIZED_CLIENT, "invalid Ranger PDP response")
    decision = decisions[0]
    if decision.allowed:
        return None
    target = request.context["target_deployment"]
    return ExchangeError(
        UNAUTHORIZED_CLIENT,
        f"{request.user} may not delegate to {target}: {decision.reason}",
        qualifying=is_qualifying_denial("policy_denied", policy_origin=decision.origin),
    )


def _delegation_context(
    session: Session,
    settings: ControlSettings,
    parent_token: str,
    actor_token: str,
    *,
    consume_actor: bool,
) -> tuple[GrantClaims, db.Grant, db.Deployment, PolicyBundle, AccessRequest]:
    """Read the grant and deployment state that determines the exact Ranger request."""
    try:
        claims = GrantClaims.model_validate(
            verify_jwt(parent_token, issuer_jwks(settings), typ=TYP_GRANT, audience=GATEWAY_AUDIENCE, issuer=CONTROL_ISSUER)
        )
    except (TokenError, ValidationError) as exc:
        raise ExchangeError(INVALID_GRANT, f"parent grant token is invalid: {exc}") from exc
    _, child_deployment = _verify_actor(session, actor_token, consume=consume_actor)

    parent = session.get(db.Grant, claims.grant_id)
    if parent is None:
        raise ExchangeError(INVALID_GRANT, f"unknown parent grant {claims.grant_id}")
    if (claims.tenant, claims.act.sub, claims.act.run) != (parent.tenant, parent.deployment_id, parent.run_id):
        raise ExchangeError(INVALID_GRANT, "parent grant token does not match registered authority")
    problems = states.chain_state(session, parent.id).chain_problems(parent.id, now=time.time())
    if problems:
        raise ExchangeError(INVALID_GRANT, "parent grant is not usable: " + "; ".join(problems))

    bundle = _active_bundle(session, parent.tenant)
    request = AccessRequest(
        service=TOOLS_SERVICE,
        user=parent.deployment_id,
        resource={"tenant": parent.tenant, "server": "*", "tool": "*"},
        access="delegate",
        context={"target_deployment": child_deployment.id},
    )
    return claims, parent, child_deployment, bundle, request


def _create_child(
    session: Session,
    settings: ControlSettings,
    claims: GrantClaims,
    parent: db.Grant,
    child_deployment: db.Deployment,
    bundle: PolicyBundle,
    scope: str | None,
    run_id: str | None,
) -> IssuedGrant:
    """Apply delegation limits and create the run and child together."""
    now = time.time()
    defaults = bundle.grant_defaults
    parent_scope = Scope.model_validate(parent.scope)
    if parent.depth + 1 > defaults.max_depth:
        raise ExchangeError(
            INVALID_GRANT, f"delegation depth {parent.depth + 1} exceeds {defaults.max_depth}", qualifying=True
        )
    children = _count_active(session, parent.tenant, db.Grant.parent_id == parent.id, now)
    if children >= parent_scope.max_children:
        raise ExchangeError(
            INVALID_GRANT, f"parent already has {children} active children (max {parent_scope.max_children})", qualifying=True
        )
    descendants = _count_active(
        session, parent.tenant, (db.Grant.root_id == parent.root_id) & (db.Grant.id != parent.root_id), now
    )
    if descendants >= defaults.max_active_descendants:
        raise ExchangeError(
            INVALID_GRANT, f"grant tree already has {descendants} active descendants", qualifying=True
        )

    cumulative_children = session.scalar(
        select(func.count()).select_from(db.Grant).where(
            db.Grant.tenant == parent.tenant, db.Grant.root_id == parent.root_id, db.Grant.depth >= 1
        )
    )
    evaluation = evaluate_candidate(
        BehaviorCandidate(
            boundary="control", tenant=parent.tenant, purpose=parent.purpose, purpose_version=parent.purpose_version,
            mandate_id=parent.mandate_id, is_child_exchange=True,
        ),
        UsageSnapshot(children_in_workflow=cumulative_children or 0),
        now,
        bundle=bundle,
    )
    if not evaluation.allowed:
        raise ExchangeError(INVALID_GRANT, evaluation.detail, qualifying=True)

    try:
        child_scope = narrow(parent_scope, _parse_scope(scope))
    except ScopeError as exc:
        raise ExchangeError(INVALID_SCOPE, str(exc)) from exc

    run = _bind_run(session, child_deployment, run_id, parent_run_id=parent.run_id)
    return _create_grant(
        session,
        settings,
        tenant=parent.tenant,
        parent=parent,
        subject=parent.subject,
        mandate_id=parent.mandate_id,
        deployment=child_deployment,
        run=run,
        purpose=parent.purpose,
        purpose_version=parent.purpose_version,
        scope=child_scope,
        now=now,
        expires_at=min(parent.expires_at, now + defaults.ttl_seconds),
        act=Actor(sub=child_deployment.id, run=run.id, act=claims.act),
    )


# --- shared steps ----------------------------------------------------------------


def _verify_actor(
    session: Session, actor_token: str, *, consume: bool = True
) -> tuple[ActorAssertion, db.Deployment]:
    """Verify the actor is active. Record it as seen only when consuming the assertion."""
    try:
        actor, deployment = verify_actor(session, actor_token, consume=consume)
    except AuthError as exc:
        raise ExchangeError(UNAUTHORIZED_CLIENT, str(exc)) from exc
    if deployment.status != "active":
        raise ExchangeError(UNAUTHORIZED_CLIENT, f"deployment {deployment.id} is {deployment.status}")
    if consume:
        deployment.last_seen = time.time()
    return actor, deployment


def _verify_task_assertion(session: Session, token: str, tenant: str) -> TaskAssertion:
    """A trusted issuer of ``tenant`` signed this task assertion, and it is fresh and unused."""
    try:
        issuer_id = unverified_claims(token).get("iss")
    except TokenError as exc:
        raise ExchangeError(INVALID_GRANT, str(exc)) from exc
    issuer = session.get(db.Issuer, (tenant, issuer_id)) if isinstance(issuer_id, str) else None
    if issuer is None:
        raise ExchangeError(INVALID_GRANT, f"issuer {issuer_id!r} is not trusted by tenant {tenant!r}")
    try:
        claims = verify_jwt(token, issuer.jwks, typ=TYP_TASK_ASSERTION, audience=CONTROL_AUDIENCE, issuer=issuer.id)
        task = TaskAssertion.model_validate(claims)
    except (TokenError, ValidationError) as exc:
        raise ExchangeError(INVALID_GRANT, f"task assertion is invalid: {exc}") from exc
    if task.tenant != tenant:
        raise ExchangeError(INVALID_GRANT, "task assertion is for another tenant")
    if task.exp - task.iat > MAX_ASSERTION_LIFETIME:
        raise ExchangeError(INVALID_GRANT, f"task assertion lives longer than {MAX_ASSERTION_LIFETIME} s")
    try:
        consume_jti(session, issuer.id, task.jti, task.exp)
    except AuthError as exc:
        raise ExchangeError(INVALID_GRANT, str(exc)) from exc
    return task


def _active_bundle(session: Session, tenant: str) -> PolicyBundle:
    bundle = states.active_bundle(session, tenant)
    if bundle is None:
        raise ExchangeError(INVALID_GRANT, f"tenant {tenant!r} has no active policy bundle")
    return bundle


def _has_delegation_policy(bundle: PolicyBundle, deployment_id: str) -> bool:
    """Set the grant capability hint. Ranger still decides each exact child request."""
    return any(
        policy.service == TOOLS_SERVICE
        and policy.effect == "allow"
        and "delegate" in policy.access
        and (deployment_id in policy.users or "*" in policy.users)
        for policy in bundle.policies
    )


def _parse_scope(scope: str | None) -> Scope | None:
    if not scope:
        return None
    try:
        return Scope.model_validate(json.loads(scope))
    except (ValueError, ValidationError) as exc:
        raise ExchangeError(INVALID_SCOPE, f"scope is not a valid JSON Scope: {exc}") from exc


def _within(entitled: Scope, requested: Scope | None) -> Scope:
    """The requested scope if it fits inside the entitlement, else invalid_scope."""
    if requested is None:
        return entitled
    problems = subset_problems(entitled, requested)
    if problems:
        raise ExchangeError(INVALID_SCOPE, "; ".join(problems))
    return requested


def _count_active(session: Session, tenant: str, condition, now: float) -> int:
    query = select(func.count()).select_from(db.Grant).where(
        db.Grant.tenant == tenant, condition, db.Grant.status == "active", db.Grant.expires_at > now
    )
    return session.scalar(query) or 0


def _bind_run(session: Session, deployment: db.Deployment, run_id: str | None, parent_run_id: str | None) -> db.Run:
    """Create a new run, or bind an existing unbound, active run of this deployment."""
    if run_id is None:
        run = db.Run(
            id=ids.new_id(ids.RUN),
            tenant=deployment.tenant,
            deployment_id=deployment.id,
            parent_run_id=parent_run_id,
            status="active",
            created_at=time.time(),
        )
        session.add(run)
        session.flush()
        return run
    run = session.get(db.Run, run_id)
    if run is None or run.deployment_id != deployment.id or run.tenant != deployment.tenant:
        raise ExchangeError(INVALID_REQUEST, f"run {run_id!r} is not a run of deployment {deployment.id}")
    if run.status != "active":
        raise ExchangeError(INVALID_REQUEST, f"run {run_id!r} is {run.status}")
    if session.scalar(select(db.Grant.id).where(db.Grant.run_id == run_id)) is not None:
        raise ExchangeError(INVALID_REQUEST, f"run {run_id!r} already holds a grant (one grant per run)")
    run.parent_run_id = parent_run_id
    return run


def _create_grant(
    session: Session,
    settings: ControlSettings,
    *,
    tenant: str,
    parent: db.Grant | None,
    subject: str,
    mandate_id: str | None,
    deployment: db.Deployment,
    run: db.Run,
    purpose: str,
    purpose_version: int,
    scope: Scope,
    now: float,
    expires_at: float,
    act: Actor,
) -> IssuedGrant:
    """Insert the grant, append run.updated + grant.issued, and sign the grant token."""
    grant_id = ids.new_id(ids.GRANT)
    grant = db.Grant(
        id=grant_id,
        tenant=tenant,
        parent_id=parent.id if parent else None,
        root_id=parent.root_id if parent else grant_id,
        depth=parent.depth + 1 if parent else 0,
        subject=subject,
        mandate_id=mandate_id,
        deployment_id=deployment.id,
        run_id=run.id,
        purpose=purpose,
        purpose_version=purpose_version,
        scope=scope.model_dump(mode="json"),
        issued_at=now,
        expires_at=expires_at,
        status="active",
    )
    session.add(grant)
    session.flush()
    append_event(session, tenant, events.RUN_UPDATED, states.run_state(run).model_dump(mode="json"))
    append_event(session, tenant, events.GRANT_ISSUED, states.grant_state(grant).model_dump(mode="json"))

    claims = GrantClaims(
        sub=subject,
        tenant=tenant,
        grant_id=grant_id,
        parent_grant_id=grant.parent_id,
        root_grant_id=grant.root_id,
        act=act,
        purpose=purpose,
        purpose_version=purpose_version,
        scope=scope,
        mandate_id=mandate_id,
        iat=int(now),
        exp=int(expires_at),  # rounded down: the token never outlives the grant
        jti=ids.new_id(ids.TOKEN),
    )
    token = sign_jwt(claims.model_dump(mode="json", exclude_none=True), settings.issuer_key_pem, settings.issuer_kid, TYP_GRANT)
    return IssuedGrant(grant=grant, token=token, expires_in=max(int(expires_at - now), 0))
