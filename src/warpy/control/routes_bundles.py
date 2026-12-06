"""Policy bundle lifecycle: propose, approve (= activate), roll back, read.

Separation of duties: an ``author`` proposes, a DIFFERENT person with the
``approver`` role approves. Approval activates the bundle in one transaction:

1. upsert every purpose of the bundle (``purpose.updated``); every purpose
   version of the tenant that is NOT in the new bundle becomes ``retired``,
   and every grant bound to it is revoked (cascading);
2. upsert every mandate (``mandate.updated``);
3. ``policy.activated`` with the full bundle.

Rollback re-runs the same activation for an older bundle. It never touches
grants: revocations are tombstones and stay revoked.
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
from warpy.core import events
from warpy.core.bundle import PolicyBundle

router = APIRouter()
viewer = require_operator("viewer")
author = require_operator("author")
approver = require_operator("approver")


class ProposeIn(BaseModel):
    bundle: PolicyBundle


def _bundle_row(session: Session, tenant: str, version: str) -> db.PolicyBundleRow:
    row = session.get(db.PolicyBundleRow, (tenant, version))
    if row is None:
        raise HTTPException(404, f"unknown bundle {tenant}/{version}")
    return row


def activate(session: Session, row: db.PolicyBundleRow) -> int:
    """Make ``row`` the tenant's active bundle; returns the seq of ``policy.activated``."""
    bundle = PolicyBundle.model_validate(row.bundle)
    tenant, now = row.tenant, time.time()
    for other in list(
        session.scalars(
            select(db.PolicyBundleRow).where(db.PolicyBundleRow.tenant == tenant, db.PolicyBundleRow.status == "active")
        )
    ):
        if other.version != row.version:
            other.status = "superseded"
    row.status, row.activated_at = "active", now

    in_bundle = set()
    for purpose_def in bundle.purposes.values():
        in_bundle.add((purpose_def.name, purpose_def.version))
        purpose = session.get(db.Purpose, (tenant, purpose_def.name, purpose_def.version))
        if purpose is None:
            purpose = db.Purpose(tenant=tenant, name=purpose_def.name, version=purpose_def.version)
            session.add(purpose)
        purpose.status, purpose.definition = purpose_def.status, purpose_def.model_dump(mode="json")
        append_event(session, tenant, events.PURPOSE_UPDATED, states.purpose_state(purpose).model_dump(mode="json"))
    for purpose in list(session.scalars(select(db.Purpose).where(db.Purpose.tenant == tenant, db.Purpose.status == "active"))):
        if (purpose.name, purpose.version) not in in_bundle:
            purpose.status = "retired"
            append_event(session, tenant, events.PURPOSE_UPDATED, states.purpose_state(purpose).model_dump(mode="json"))
            # Retiring a purpose revokes the grants bound to it, so a later rollback
            # that brings the purpose back can never revive them (revocations are tombstones).
            bound = revocation.active_root_grants(session, tenant, purpose=purpose.name, purpose_version=purpose.version)
            if bound:
                revocation.revoke_trees(
                    session, tenant, [g.id for g in bound], f"purpose {purpose.name}@{purpose.version} retired",
                    requested_by="policy-activation", target=f"purpose:{purpose.name}@{purpose.version}",
                )

    for mandate_def in bundle.mandates.values():
        mandate = session.get(db.Mandate, mandate_def.id)
        if mandate is not None and mandate.tenant != tenant:
            raise HTTPException(409, f"mandate {mandate_def.id!r} belongs to another tenant")
        if mandate is None:
            mandate = db.Mandate(id=mandate_def.id, tenant=tenant, status=mandate_def.status)
            session.add(mandate)
        elif mandate_def.status == "suspended":
            mandate.status = "suspended"
        # An operator's suspension is kept: only POST /v1/mandates/{id}/resume lifts it.
        mandate.deployment_id, mandate.purpose = mandate_def.deployment, mandate_def.purpose
        mandate.department, mandate.sponsor = mandate_def.department, mandate_def.sponsor
        mandate.scope = mandate_def.scope.model_dump(mode="json")
        append_event(session, tenant, events.MANDATE_UPDATED, states.mandate_state(mandate).model_dump(mode="json"))

    event = append_event(
        session,
        tenant,
        events.POLICY_ACTIVATED,
        {"tenant": tenant, "version": row.version, "bundle": bundle.model_dump(mode="json")},
    )
    return event.seq


@router.post("/v1/policy-bundles")
def propose_bundle(body: ProposeIn, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(author)) -> dict:
    bundle = body.bundle
    with store.write() as session:
        if session.get(db.Tenant, bundle.tenant) is None:
            raise HTTPException(404, f"unknown tenant {bundle.tenant!r}")
        if session.get(db.PolicyBundleRow, (bundle.tenant, bundle.version)) is not None:
            raise HTTPException(409, f"bundle {bundle.tenant}/{bundle.version} already exists")
        session.add(
            db.PolicyBundleRow(
                tenant=bundle.tenant,
                version=bundle.version,
                status="proposed",
                author=operator.name,
                bundle=bundle.model_dump(mode="json"),
                proposed_at=time.time(),
            )
        )
    return {"tenant": bundle.tenant, "version": bundle.version, "status": "proposed", "author": operator.name}


@router.post("/v1/policy-bundles/{tenant}/{version}/approve")
def approve_bundle(
    tenant: str, version: str, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(approver)
) -> dict:
    with store.write() as session:
        row = _bundle_row(session, tenant, version)
        if row.author == operator.name:
            raise HTTPException(403, "the approver must be a different person from the author")
        if row.status != "proposed":
            raise HTTPException(409, f"bundle {tenant}/{version} is {row.status}, not proposed")
        row.approver, row.approved_at = operator.name, time.time()
        seq = activate(session, row)
    return {"tenant": tenant, "version": version, "status": "active", "author": row.author, "approver": operator.name, "seq": seq}


@router.post("/v1/policy-bundles/{tenant}/{version}/rollback")
def rollback_bundle(
    tenant: str, version: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(approver)
) -> dict:
    """Re-activate a bundle that was active before. Grants are not touched."""
    with store.write() as session:
        row = _bundle_row(session, tenant, version)
        if row.approved_at is None:
            raise HTTPException(409, f"bundle {tenant}/{version} was never approved")
        seq = activate(session, row)
    return {"tenant": tenant, "version": version, "status": "active", "seq": seq}


@router.get("/v1/policy-bundles/{tenant}/active")
def get_active_bundle(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> dict:
    with store.read() as session:
        bundle = states.active_bundle(session, tenant)
    if bundle is None:
        raise HTTPException(404, f"tenant {tenant!r} has no active bundle")
    return bundle.model_dump(mode="json")


@router.get("/v1/policy-bundles/{tenant}")
def bundle_history(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    with store.read() as session:
        rows = session.scalars(
            select(db.PolicyBundleRow).where(db.PolicyBundleRow.tenant == tenant).order_by(db.PolicyBundleRow.proposed_at)
        )
        return [
            {
                "version": row.version,
                "status": row.status,
                "author": row.author,
                "approver": row.approver,
                "proposed_at": row.proposed_at,
                "approved_at": row.approved_at,
                "activated_at": row.activated_at,
            }
            for row in rows
        ]
