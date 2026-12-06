"""Evidence endpoints: boundaries ship records and outcomes; operators read, trace, verify, export.

Every operator read of evidence is first written to the access log (who, what,
when). If that write fails, the read fails too: evidence is never read
without leaving a trace.
"""

import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from warpy.control import db, evidence
from warpy.control.auth import OperatorIdentity, require_boundary, require_operator
from warpy.control.store import Store, get_store
from warpy.core.evidence import DecisionRecord, Outcome

router = APIRouter()
viewer = require_operator("viewer")
responder = require_operator("responder")


class RecordsIn(BaseModel):
    records: list[DecisionRecord]


class OutcomesIn(BaseModel):
    outcomes: list[Outcome]


def log_access(store: Store, operator: OperatorIdentity, what: str, tenant: str | None) -> None:
    with store.write() as session:
        session.add(db.EvidenceAccess(who=operator.name, what=what, tenant=tenant, at=time.time()))


@router.post("/v1/evidence/records")
def ingest_records(body: RecordsIn, store: Store = Depends(get_store), boundary_id: str = Depends(require_boundary)) -> dict:
    """Idempotent by record_id: re-sending a record is accepted and stored once."""
    try:
        with store.write() as session:
            new = evidence.ingest_records(session, boundary_id, body.records)
    except ValueError as exc:
        raise HTTPException(403, str(exc)) from exc
    return {"accepted": len(body.records), "new": new}


@router.post("/v1/evidence/outcomes")
def ingest_outcomes(body: OutcomesIn, store: Store = Depends(get_store), boundary_id: str = Depends(require_boundary)) -> dict:
    """Idempotent by outcome_id."""
    try:
        with store.write() as session:
            new = evidence.ingest_outcomes(session, boundary_id, body.outcomes)
    except ValueError as exc:
        raise HTTPException(403, str(exc)) from exc
    return {"accepted": len(body.outcomes), "new": new}


@router.get("/v1/evidence/records")
def list_records(
    tenant: str | None = None,
    grant_id: str | None = None,
    verdict: str | None = None,
    boundary: str | None = None,
    since: float | None = None,
    limit: int = 1000,
    store: Store = Depends(get_store),
    operator: OperatorIdentity = Depends(viewer),
) -> list[dict]:
    """Records filtered by tenant, grant, verdict, boundary ID and decided_at >= since."""
    log_access(store, operator, f"records grant_id={grant_id} verdict={verdict} boundary={boundary}", tenant)
    query = select(db.EvidenceRecord)
    for column, value in [("tenant", tenant), ("grant_id", grant_id), ("verdict", verdict), ("boundary_id", boundary)]:
        if value is not None:
            query = query.where(getattr(db.EvidenceRecord, column) == value)
    if since is not None:
        query = query.where(db.EvidenceRecord.decided_at >= since)
    with store.read() as session:
        rows = session.scalars(query.order_by(db.EvidenceRecord.ingest_seq).limit(max(1, min(limit, 10000))))
        return [row.record for row in rows]


@router.get("/v1/evidence/trace/{operation_id}")
def trace(operation_id: str, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(viewer)) -> dict:
    log_access(store, operator, f"trace {operation_id}", None)
    with store.read() as session:
        result = evidence.trace(session, operation_id)
    if result is None:
        raise HTTPException(404, f"no evidence for operation {operation_id!r}")
    return result


@router.post("/v1/evidence/checkpoints")
def checkpoint(store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    """Sign the store's current chain head (Ed25519)."""
    try:
        with store.write() as session:
            row = evidence.make_checkpoint(session, store.settings.evidence_key_pem)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return evidence.checkpoint_dict(row)


@router.get("/v1/evidence/verify")
def verify(tenant: str | None = None, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(viewer)) -> dict:
    log_access(store, operator, "verify", tenant)
    with store.read() as session:
        problems = evidence.verify(session, tenant)
    return {"ok": not problems, "problems": problems}


@router.get("/v1/evidence/export")
def export(tenant: str, store: Store = Depends(get_store), operator: OperatorIdentity = Depends(viewer)) -> dict:
    """Everything needed to re-verify a tenant's evidence offline."""
    log_access(store, operator, "export", tenant)
    with store.read() as session:
        records = session.scalars(
            select(db.EvidenceRecord).where(db.EvidenceRecord.tenant == tenant).order_by(db.EvidenceRecord.ingest_seq)
        )
        outcomes = session.scalars(
            select(db.EvidenceOutcome).where(db.EvidenceOutcome.tenant == tenant).order_by(db.EvidenceOutcome.at)
        )
        checkpoints = session.scalars(select(db.EvidenceCheckpoint).order_by(db.EvidenceCheckpoint.signed_at))
        return {
            "tenant": tenant,
            "exported_at": time.time(),
            "records": [row.record for row in records],
            "outcomes": [row.outcome for row in outcomes],
            "checkpoints": [evidence.checkpoint_dict(row) for row in checkpoints],
            "public_key": evidence.public_key_pem(store.settings.evidence_key_pem),
        }


@router.get("/v1/evidence/access-log")
def access_log(tenant: str | None = None, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    """Who read evidence, what and when (not itself logged, to avoid a loop)."""
    query = select(db.EvidenceAccess).order_by(db.EvidenceAccess.id)
    if tenant is not None:
        query = query.where(db.EvidenceAccess.tenant == tenant)
    with store.read() as session:
        return [{"who": r.who, "what": r.what, "tenant": r.tenant, "at": r.at} for r in session.scalars(query)]
