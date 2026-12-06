"""Policy approval and activation bracket publication to Ranger.

A different operator approves the author's proposed bundle. Pause withdraws
the active bundle from every boundary before policies are published. Activation
records the verified Ranger revisions with the bundle and updates authority in
one transaction. Rollback prepares a previously approved bundle for publication;
it never restores a revoked grant.
"""

import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, StrictInt
from sqlalchemy import select
from sqlalchemy.orm import Session

from warpy.control import db, revocation, states
from warpy.control.auth import OperatorIdentity, require_operator
from warpy.control.outbox import append_event, head_seq
from warpy.control.store import Store, get_store
from warpy.core import events
from warpy.core.bundle import PolicyBundle

router = APIRouter()
viewer = require_operator("viewer")
author = require_operator("author")
approver = require_operator("approver")


class ProposeIn(BaseModel):
    bundle: PolicyBundle


class ActivateIn(BaseModel):
    ranger_policy_versions: dict[
        Annotated[str, Field(pattern=r"^[1-9][0-9]*$")], Annotated[StrictInt, Field(gt=0)]
    ] = Field(min_length=1)


def _active_row(session: Session, tenant: str) -> db.PolicyBundleRow | None:
    return session.scalar(
        select(db.PolicyBundleRow).where(db.PolicyBundleRow.tenant == tenant, db.PolicyBundleRow.status == "active")
    )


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
            select(db.PolicyBundleRow).where(db.PolicyBundleRow.tenant == tenant, db.PolicyBundleRow.status == "paused")
        )
    ):
        if other.version != row.version:
            other.status = "superseded"
    row.status, row.activated_at = "active", now

    prior_active = list(session.scalars(select(db.Purpose).where(db.Purpose.tenant == tenant, db.Purpose.status == "active")))
    next_active = set()
    for purpose_def in bundle.purposes.values():
        if purpose_def.status == "active":
            next_active.add((purpose_def.name, purpose_def.version))
        purpose = session.get(db.Purpose, (tenant, purpose_def.name, purpose_def.version))
        if purpose is None:
            purpose = db.Purpose(tenant=tenant, name=purpose_def.name, version=purpose_def.version)
            session.add(purpose)
        purpose.status, purpose.definition = purpose_def.status, purpose_def.model_dump(mode="json")
        append_event(session, tenant, events.PURPOSE_UPDATED, states.purpose_state(purpose).model_dump(mode="json"))
    for purpose in prior_active:
        if (purpose.name, purpose.version) in next_active:
            continue
        if purpose.status != "retired":
            purpose.status = "retired"
            append_event(session, tenant, events.PURPOSE_UPDATED, states.purpose_state(purpose).model_dump(mode="json"))
        # Both omission and explicit retirement must create tombstones.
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
                bundle=bundle.model_dump(mode="json", exclude={"ranger_policy_versions"}),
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
        row.approver, row.approved_at, row.status = operator.name, time.time(), "approved"
    return {"tenant": tenant, "version": version, "status": "approved", "author": row.author, "approver": row.approver}


@router.post("/v1/policy-bundles/{tenant}/pause")
def pause_bundle(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(approver)) -> dict:
    """Withdraw the active bundle. Boundaries acknowledge before Ranger publication begins."""
    with store.write() as session:
        if session.get(db.Tenant, tenant) is None:
            raise HTTPException(404, f"unknown tenant {tenant!r}")
        active = _active_row(session, tenant)
        if active is None:
            pause = session.scalar(
                select(db.OutboxEvent).where(
                    db.OutboxEvent.tenant == tenant, db.OutboxEvent.type == events.POLICY_PAUSED
                ).order_by(db.OutboxEvent.seq.desc()).limit(1)
            )
            return {
                "tenant": tenant, "version": pause.data["version"] if pause else None,
                "status": "paused", "seq": pause.seq if pause else head_seq(session),
            }
        active.status = "paused"
        event = append_event(session, tenant, events.POLICY_PAUSED, {"tenant": tenant, "version": active.version})
    return {"tenant": tenant, "version": active.version, "status": "paused", "seq": event.seq}


@router.post("/v1/policy-bundles/{tenant}/{version}/activate")
def activate_bundle(
    tenant: str, version: str, body: ActivateIn,
    store: Store = Depends(get_store), _: OperatorIdentity = Depends(approver),
) -> dict:
    """Activate the reviewed bundle after the publisher verifies the live Ranger revisions."""
    with store.write() as session:
        row = _bundle_row(session, tenant, version)
        if row.approved_at is None or row.status not in {"approved", "paused"}:
            raise HTTPException(409, "approve this bundle before activating it")
        if _active_row(session, tenant) is not None:
            raise HTTPException(409, "pause the active bundle before activating another")
        row.bundle = {**row.bundle, "ranger_policy_versions": body.ranger_policy_versions}
        seq = activate(session, row)
    return {"tenant": tenant, "version": version, "status": "active", "seq": seq}


@router.post("/v1/policy-bundles/{tenant}/{version}/rollback")
def rollback_bundle(
    tenant: str, version: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(approver)
) -> dict:
    """Prepare a previously active bundle for publication and verification."""
    with store.write() as session:
        row = _bundle_row(session, tenant, version)
        if row.approved_at is None or row.activated_at is None:
            raise HTTPException(409, f"bundle {tenant}/{version} was never activated")
        if row.status == "active":
            raise HTTPException(409, "pause the currently active bundle before republishing it")
        row.status = "approved"
    return {"tenant": tenant, "version": version, "status": "approved"}


@router.get("/v1/policy-bundles/{tenant}/active")
def get_active_bundle(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> dict:
    with store.read() as session:
        bundle = states.active_bundle(session, tenant)
    if bundle is None:
        raise HTTPException(404, f"tenant {tenant!r} has no active bundle")
    return bundle.model_dump(mode="json")


@router.get("/v1/policy-bundles/{tenant}/{version}/bundle")
def get_bundle(
    tenant: str, version: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)
) -> dict:
    """Read the stored bundle that the publisher must send to Ranger."""
    with store.read() as session:
        return PolicyBundle.model_validate(_bundle_row(session, tenant, version).bundle).model_dump(mode="json")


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
