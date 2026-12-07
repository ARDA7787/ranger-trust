"""Registry endpoints: tenants, principals, agents, deployments, runs, issuers, boundaries.

These are the objects grants are built from. Every change that a boundary must
know about (principal, deployment, run) appends its outbox event in the same
transaction as the change.
"""

import time
from typing import Literal

import jwt
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warpy.control import db, revocation, states
from warpy.control.auth import OperatorIdentity, require_operator
from warpy.control.outbox import append_event
from warpy.control.store import Store, get_store
from warpy.core import events
from warpy.core.tokens import make_jwks

router = APIRouter()
viewer = require_operator("viewer")
responder = require_operator("responder")


class TenantIn(BaseModel):
    id: str


class PrincipalIn(BaseModel):
    id: str
    tenant: str
    kind: Literal["person", "workload"] = "person"
    groups: list[str] = []
    status: Literal["active", "disabled"] = "active"


class AgentIn(BaseModel):
    id: str
    tenant: str
    name: str
    owner: str


class VersionIn(BaseModel):
    id: str
    digest: str


class DeploymentIn(BaseModel):
    id: str
    tenant: str
    agent_id: str
    version_id: str
    jwk: dict


class IssuerIn(BaseModel):
    id: str
    tenant: str
    jwks: dict


class BoundaryIn(BaseModel):
    id: str
    kind: Literal["gateway", "data"]
    jwk: dict


def require_tenant(session: Session, tenant: str) -> None:
    if session.get(db.Tenant, tenant) is None:
        raise HTTPException(404, f"unknown tenant {tenant!r}")


def check_public_jwk(jwk: dict) -> None:
    """Reject anything that is not a usable public key (and never store private parts)."""
    if "d" in jwk:
        raise HTTPException(400, "send the public key only")
    try:
        jwt.PyJWK(jwk)
    except jwt.PyJWTError as exc:
        raise HTTPException(400, f"invalid JWK: {exc}") from exc


# --- tenants and principals --------------------------------------------------------


@router.post("/v1/tenants")
def create_tenant(body: TenantIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    with store.write() as session:
        if session.get(db.Tenant, body.id) is None:
            session.add(db.Tenant(id=body.id, created_at=time.time()))
    return {"id": body.id}


@router.post("/v1/principals")
def upsert_principal(
    body: PrincipalIn, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(responder)
) -> dict:
    with store.write() as session:
        require_tenant(session, body.tenant)
        principal = session.get(db.Principal, body.id)
        if principal is not None and principal.tenant != body.tenant:
            raise HTTPException(409, f"principal {body.id!r} belongs to another tenant")
        if principal is None:
            principal = db.Principal(id=body.id, tenant=body.tenant)
            session.add(principal)
        principal.kind, principal.groups = body.kind, body.groups
        if body.status == "disabled" and principal.status == "active":
            revocation.disable_principal(session, principal, requested_by=operator.name)
        else:
            principal.status = body.status
            append_event(session, body.tenant, events.PRINCIPAL_UPDATED, states.principal_state(principal).model_dump(mode="json"))
    return states.principal_state(principal).model_dump(mode="json")


@router.get("/v1/principals")
def list_principals(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    with store.read() as session:
        rows = session.scalars(select(db.Principal).where(db.Principal.tenant == tenant).order_by(db.Principal.id))
        return [states.principal_state(row).model_dump(mode="json") for row in rows]


# --- agents and deployments ----------------------------------------------------


@router.post("/v1/agents")
def create_agent(body: AgentIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    with store.write() as session:
        require_tenant(session, body.tenant)
        agent = session.get(db.AgentDefinition, body.id)
        if agent is not None and agent.tenant != body.tenant:
            raise HTTPException(409, f"agent {body.id!r} belongs to another tenant")
        if agent is None:
            agent = db.AgentDefinition(id=body.id, tenant=body.tenant)
            session.add(agent)
        agent.name, agent.owner = body.name, body.owner
    return body.model_dump()


@router.post("/v1/agents/{agent_id}/versions")
def create_version(
    agent_id: str, body: VersionIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)
) -> dict:
    with store.write() as session:
        agent = session.get(db.AgentDefinition, agent_id)
        if agent is None:
            raise HTTPException(404, f"unknown agent {agent_id!r}")
        version = session.get(db.AgentVersion, body.id)
        if version is not None and version.agent_id != agent_id:
            raise HTTPException(409, f"version {body.id!r} belongs to another agent")
        if version is None:
            session.add(db.AgentVersion(id=body.id, tenant=agent.tenant, agent_id=agent_id, digest=body.digest))
        else:
            version.digest = body.digest
    return {"id": body.id, "agent_id": agent_id, "digest": body.digest}


@router.post("/v1/deployments")
def upsert_deployment(body: DeploymentIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    """Register a deployment and its public key. Re-registering never un-suspends it."""
    check_public_jwk(body.jwk)
    with store.write() as session:
        require_tenant(session, body.tenant)
        version = session.get(db.AgentVersion, body.version_id)
        if version is None or version.agent_id != body.agent_id or version.tenant != body.tenant:
            raise HTTPException(404, f"unknown version {body.version_id!r} of agent {body.agent_id!r}")
        deployment = session.get(db.Deployment, body.id)
        if deployment is not None and deployment.tenant != body.tenant:
            raise HTTPException(409, f"deployment {body.id!r} belongs to another tenant")
        if deployment is None:
            deployment = db.Deployment(id=body.id, tenant=body.tenant, status="active")
            session.add(deployment)
        deployment.agent_id, deployment.version_id, deployment.jwk = body.agent_id, body.version_id, body.jwk
        session.flush()
        state = states.deployment_state(deployment).model_dump(mode="json")
        append_event(session, body.tenant, events.DEPLOYMENT_UPDATED, state)
    return state


@router.get("/v1/deployments")
def list_deployments(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    """Deployments with discovery info: last time seen, active runs, and whether idle."""
    with store.read() as session:
        active_runs = dict(
            session.execute(
                select(db.Run.deployment_id, func.count())
                .where(db.Run.tenant == tenant, db.Run.status == "active")
                .group_by(db.Run.deployment_id)
            ).all()
        )
        result = []
        for row in session.scalars(select(db.Deployment).where(db.Deployment.tenant == tenant).order_by(db.Deployment.id)):
            runs = active_runs.get(row.id, 0)
            item = states.deployment_state(row).model_dump(mode="json")
            item.update({"last_seen": row.last_seen, "active_runs": runs, "idle": runs == 0})
            result.append(item)
        return result


@router.post("/v1/deployments/{deployment_id}/suspend")
def suspend_deployment(
    deployment_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)
) -> dict:
    with store.write() as session:
        deployment = _deployment(session, deployment_id)
        suspended = revocation.suspend_deployment(session, deployment)
        state = states.deployment_state(deployment).model_dump(mode="json")
    return {**state, "suspended_runs": suspended}


@router.post("/v1/deployments/{deployment_id}/resume")
def resume_deployment(deployment_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    with store.write() as session:
        deployment = _deployment(session, deployment_id)
        deployment.status = "active"
        state = states.deployment_state(deployment).model_dump(mode="json")
        append_event(session, deployment.tenant, events.DEPLOYMENT_UPDATED, state)
    return state


def _deployment(session: Session, deployment_id: str) -> db.Deployment:
    deployment = session.get(db.Deployment, deployment_id)
    if deployment is None:
        raise HTTPException(404, f"unknown deployment {deployment_id!r}")
    return deployment


# --- runs ----------------------------------------------------------------------


@router.get("/v1/runs")
def list_runs(
    tenant: str,
    deployment_id: str | None = None,
    store: Store = Depends(get_store),
    _: OperatorIdentity = Depends(viewer),
) -> list[dict]:
    with store.read() as session:
        query = select(db.Run).where(db.Run.tenant == tenant)
        if deployment_id is not None:
            query = query.where(db.Run.deployment_id == deployment_id)
        return [states.run_state(row).model_dump(mode="json") for row in session.scalars(query.order_by(db.Run.created_at))]


@router.post("/v1/runs/{run_id}/suspend")
def suspend_run(run_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    with store.write() as session:
        run = session.get(db.Run, run_id)
        if run is None:
            raise HTTPException(404, f"unknown run {run_id!r}")
        revocation.suspend_run(session, run)
        return states.run_state(run).model_dump(mode="json")


# --- issuers and boundaries ------------------------------------------------------


@router.post("/v1/issuers")
def upsert_issuer(body: IssuerIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    """Trust a business system (by its JWKS) to sign task assertions for one tenant."""
    for key in body.jwks.get("keys", []):
        check_public_jwk(key)
    with store.write() as session:
        require_tenant(session, body.tenant)
        issuer = session.get(db.Issuer, (body.tenant, body.id))
        if issuer is None:
            session.add(db.Issuer(tenant=body.tenant, id=body.id, jwks=body.jwks))
        else:
            issuer.jwks = body.jwks
    return {"id": body.id, "tenant": body.tenant}


@router.post("/v1/boundaries")
def upsert_boundary(body: BoundaryIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    check_public_jwk(body.jwk)
    with store.write() as session:
        boundary = session.get(db.Boundary, body.id)
        if boundary is None:
            session.add(db.Boundary(id=body.id, kind=body.kind, jwk=body.jwk, policy_versions={}))
        else:
            boundary.kind, boundary.jwk = body.kind, body.jwk
    return {"id": body.id, "kind": body.kind}


@router.get("/v1/boundaries")
def list_boundaries(store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    with store.read() as session:
        return [
            {
                "id": row.id,
                "kind": row.kind,
                "last_ack_seq": row.last_ack_seq,
                "last_ack_at": row.last_ack_at,
                "policy_versions": row.policy_versions or {},
                "lease_until": row.lease_until,
                "clock_offset_ms": row.clock_offset_ms,
            }
            for row in session.scalars(select(db.Boundary).order_by(db.Boundary.id))
        ]


@router.get("/v1/boundaries/jwks")
def boundaries_jwks(store: Store = Depends(get_store)) -> dict:
    """Public keys of every boundary, kid = boundary ID (verifies operation credentials)."""
    with store.read() as session:
        rows = session.scalars(select(db.Boundary).order_by(db.Boundary.id))
        return make_jwks(*({**row.jwk, "kid": row.id} for row in rows))
