"""Grant, approval and revocation endpoints (CONTRACTS.md section 4, "Grants, approvals, revocation").

Reading grants, previewing a revocation's blast radius, revoking (cascading),
revoking a person's grants, suspending mandates, recording approvals for
high-risk operations, and showing which boundaries have acknowledged a revocation.
"""

import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from warpy.control import db, revocation, states
from warpy.control.auth import OperatorIdentity, require_operator
from warpy.control.outbox import append_event
from warpy.control.store import Store, get_store
from warpy.core import events, ids
from warpy.core.state import ApprovalState

router = APIRouter()
viewer = require_operator("viewer")
responder = require_operator("responder")
approver = require_operator("approver")


class RevokeIn(BaseModel):
    reason: str = "revoked by operator"


class SubjectRevokeIn(BaseModel):
    reason: str = "revoked by operator"
    purpose: str | None = None
    resource: str | None = None


class ApprovalIn(BaseModel):
    tenant: str
    op_hash: str
    ttl_seconds: int = 600


def _grant(session: Session, grant_id: str) -> db.Grant:
    grant = session.get(db.Grant, grant_id)
    if grant is None:
        raise HTTPException(404, f"unknown grant {grant_id!r}")
    return grant


@router.get("/v1/grants")
def list_grants(
    tenant: str | None = None,
    subject: str | None = None,
    status: str | None = None,
    deployment_id: str | None = None,
    store: Store = Depends(get_store),
    _: OperatorIdentity = Depends(viewer),
) -> list[dict]:
    query = select(db.Grant)
    for column, value in [("tenant", tenant), ("subject", subject), ("status", status), ("deployment_id", deployment_id)]:
        if value is not None:
            query = query.where(getattr(db.Grant, column) == value)
    with store.read() as session:
        rows = session.scalars(query.order_by(db.Grant.issued_at))
        return [states.grant_state(row).model_dump(mode="json") for row in rows]


@router.get("/v1/grants/{grant_id}")
def get_grant(grant_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> dict:
    with store.read() as session:
        return states.grant_state(_grant(session, grant_id)).model_dump(mode="json")


@router.get("/v1/grants/{grant_id}/tree")
def grant_tree(grant_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> dict:
    """The grant and its descendants as nested {"grant", "children"}."""
    with store.read() as session:
        grant = _grant(session, grant_id)
        rows = session.scalars(select(db.Grant).where(db.Grant.root_id == grant.root_id, db.Grant.tenant == grant.tenant))
        children: dict[str | None, list[db.Grant]] = {}
        for row in sorted(rows, key=lambda r: r.issued_at):
            children.setdefault(row.parent_id, []).append(row)

    def node(row: db.Grant) -> dict:
        return {
            "grant": states.grant_state(row).model_dump(mode="json"),
            "children": [node(child) for child in children.get(row.id, [])],
        }

    return node(grant)


@router.get("/v1/grants/{grant_id}/preview-revoke")
def preview_revoke(grant_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> dict:
    with store.read() as session:
        return revocation.preview_revoke(session, _grant(session, grant_id))


@router.post("/v1/grants/{grant_id}/revoke")
def revoke_grant(
    grant_id: str,
    body: RevokeIn | None = None,
    store: Store = Depends(get_store),
    operator: OperatorIdentity = Depends(responder),
) -> dict:
    reason = (body or RevokeIn()).reason
    with store.write() as session:
        grant = _grant(session, grant_id)
        result = revocation.revoke_trees(session, grant.tenant, [grant.id], reason, operator.name, f"grant:{grant.id}")
    return result.as_dict()


@router.post("/v1/subjects/{principal_id}/revoke")
def revoke_subject(
    principal_id: str,
    body: SubjectRevokeIn | None = None,
    store: Store = Depends(get_store),
    operator: OperatorIdentity = Depends(responder),
) -> dict:
    """Revoke a person's root grants (and their trees), optionally for one purpose or resource."""
    body = body or SubjectRevokeIn()
    with store.write() as session:
        principal = session.get(db.Principal, principal_id)
        if principal is None:
            raise HTTPException(404, f"unknown principal {principal_id!r}")
        result = revocation.revoke_subject(session, principal, body.reason, operator.name, body.purpose, body.resource)
    return result.as_dict()


@router.post("/v1/mandates/{mandate_id}/suspend")
def suspend_mandate(
    mandate_id: str,
    body: RevokeIn | None = None,
    store: Store = Depends(get_store),
    operator: OperatorIdentity = Depends(responder),
) -> dict:
    reason = body.reason if body else "mandate suspended"
    with store.write() as session:
        mandate = _mandate(session, mandate_id)
        result = revocation.suspend_mandate(session, mandate, reason, operator.name)
        state = states.mandate_state(mandate).model_dump(mode="json")
    return {**state, "revocation": result.as_dict()}


@router.post("/v1/mandates/{mandate_id}/resume")
def resume_mandate(mandate_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    """Make the mandate usable for NEW grants. Grants revoked at suspension stay revoked."""
    with store.write() as session:
        mandate = _mandate(session, mandate_id)
        mandate.status = "active"
        state = states.mandate_state(mandate).model_dump(mode="json")
        append_event(session, mandate.tenant, events.MANDATE_UPDATED, state)
    return state


def _mandate(session: Session, mandate_id: str) -> db.Mandate:
    mandate = session.get(db.Mandate, mandate_id)
    if mandate is None:
        raise HTTPException(404, f"unknown mandate {mandate_id!r}")
    return mandate


@router.post("/v1/approvals")
def grant_approval(body: ApprovalIn, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(approver)) -> dict:
    """Approve one exact high-risk operation (by its op_hash) for ``ttl_seconds``."""
    if body.ttl_seconds <= 0:
        raise HTTPException(400, "ttl_seconds must be positive")
    now = time.time()
    approval = ApprovalState(tenant=body.tenant, op_hash=body.op_hash, approver=operator.name, expires_at=now + body.ttl_seconds)
    approval_id = ids.new_id(ids.APPROVAL)
    with store.write() as session:
        if session.get(db.Tenant, body.tenant) is None:
            raise HTTPException(404, f"unknown tenant {body.tenant!r}")
        session.add(
            db.Approval(
                id=approval_id,
                tenant=body.tenant,
                op_hash=body.op_hash,
                approver=operator.name,
                expires_at=approval.expires_at,
                created_at=now,
            )
        )
        event = append_event(session, body.tenant, events.APPROVAL_GRANTED, approval.model_dump(mode="json"))
    return {"approval_id": approval_id, "seq": event.seq, **approval.model_dump(mode="json")}


@router.get("/v1/revocations/{revocation_id}")
def get_revocation(revocation_id: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> dict:
    """The revocation and, per boundary, whether (and how fast) it acknowledged it.

    A boundary has applied the revocation once it acks any seq >= the revocation's
    seq; latency is that first ack's time minus the commit time.
    """
    with store.read() as session:
        rev = session.get(db.Revocation, revocation_id)
        if rev is None:
            raise HTTPException(404, f"unknown revocation {revocation_id!r}")
        boundaries = []
        for boundary in session.scalars(select(db.Boundary).order_by(db.Boundary.id)):
            ack = session.scalar(
                select(db.BoundaryAck)
                .where(db.BoundaryAck.boundary_id == boundary.id, db.BoundaryAck.seq >= rev.seq)
                .order_by(db.BoundaryAck.acked_at)
                .limit(1)
            )
            boundaries.append(
                {
                    "boundary_id": boundary.id,
                    "acked": ack is not None,
                    "acked_at": ack.acked_at if ack else None,
                    "latency_ms": round((ack.acked_at - rev.committed_at) * 1000, 3) if ack else None,
                }
            )
        return {
            "revocation_id": rev.id,
            "seq": rev.seq,
            "committed_at": rev.committed_at,
            "grant_ids": rev.grant_ids,
            "reason": rev.reason,
            "boundaries": boundaries,
        }
