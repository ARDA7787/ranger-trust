"""Persist behavior reports and withdraw authority in the caller's write transaction."""

from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warpy.control import db, revocation, states
from warpy.core.behavior import AnomalyRecord, AnomalyReport, effective_behavior
from warpy.core.canonical import digest

MANDATE_WINDOW_SECONDS = 86400.0


class AnomalyForbidden(ValueError):
    """A sender or grant relationship did not match the registered authority."""


class AnomalyConflict(ValueError):
    """An anomaly ID was reused with a different payload."""


def ingest(
    session: Session, sender: str, report: AnomalyReport, now: float
) -> tuple[db.AnomalyReportRow, bool]:
    """Validate a report under the serialized lock and apply each new report once."""
    if report.boundary_id != sender:
        raise AnomalyForbidden("anomaly boundary does not match the authenticated sender")

    prior = session.get(db.AnomalyReportRow, report.anomaly_id)
    if prior is not None:
        if digest(prior.payload) != digest(report.model_dump(mode="json")):
            raise AnomalyConflict("anomaly ID was already used with a different report")
        return prior, True

    grant = session.scalar(select(db.Grant).where(db.Grant.tenant == report.tenant, db.Grant.id == report.grant_id))
    run = session.scalar(select(db.Run).where(db.Run.tenant == report.tenant, db.Run.id == report.run_id))
    if (
        session.get(db.Tenant, report.tenant) is None
        or grant is None
        or run is None
        or grant.run_id != run.id
        or grant.root_id != report.workflow_id
    ):
        raise AnomalyForbidden("anomaly grant, run, workflow or tenant does not match registered authority")

    return persist(session, report, grant, run, now), False


def persist(
    session: Session, report: AnomalyReport, grant: db.Grant, run: db.Run, now: float
) -> db.AnomalyReportRow:
    """Store a validated boundary report or one generated locally by control."""
    mandate = None
    if grant.mandate_id is not None:
        mandate = session.scalar(
            select(db.Mandate).where(db.Mandate.tenant == grant.tenant, db.Mandate.id == grant.mandate_id)
        )
        if mandate is None:
            raise AnomalyForbidden("grant references an unknown mandate")

    action_taken = "flagged"
    revocation_id = None
    if report.action == "contain":
        action_taken = "none"
        if run.status == "active":
            revocation.suspend_run(session, run)
            action_taken = "run_suspended"
        if mandate is not None:
            revocation_id = _record_mandate_containment(session, mandate, grant, run, now, report.boundary_id)
            if revocation_id is not None:
                action_taken = "mandate_suspended"

    row = db.AnomalyReportRow(
        id=report.anomaly_id,
        tenant=grant.tenant,
        run_id=run.id,
        mandate_id=grant.mandate_id,
        action=report.action,
        committed_at=now,
        payload=report.model_dump(mode="json"),
        action_taken=action_taken,
        run_status=run.status,
        mandate_status=mandate.status if mandate is not None else None,
        revocation_id=revocation_id,
    )
    session.add(row)
    return row


def _record_mandate_containment(
    session: Session, mandate: db.Mandate, grant: db.Grant, run: db.Run, now: float, sender: str
) -> str | None:
    tenant = grant.tenant
    if session.get(db.MandateContainment, (tenant, mandate.id, run.id)) is not None:
        return None
    session.add(db.MandateContainment(tenant=tenant, mandate_id=mandate.id, run_id=run.id, committed_at=now))
    if mandate.status != "active":
        return None

    settings = effective_behavior(
        states.active_bundle(session, tenant), purpose=grant.purpose, mandate_id=mandate.id
    )
    distinct_runs = session.scalar(
        select(func.count()).select_from(db.MandateContainment).where(
            db.MandateContainment.tenant == tenant,
            db.MandateContainment.mandate_id == mandate.id,
            db.MandateContainment.committed_at > now - MANDATE_WINDOW_SECONDS,
            db.MandateContainment.committed_at <= now,
        )
    )
    if distinct_runs is not None and distinct_runs >= settings.escalate_mandate_after:
        return revocation.suspend_mandate(session, mandate, "behavior containment threshold reached", sender).revocation_id
    return None


def list_records(
    session: Session, tenant: str, run_id: str | None, mandate_id: str | None,
    action: Literal["flag", "contain"] | None, limit: int,
) -> list[AnomalyRecord]:
    """List one tenant's reports with a consistent order even when commit times tie."""
    query = select(db.AnomalyReportRow).where(db.AnomalyReportRow.tenant == tenant)
    if run_id is not None:
        query = query.where(db.AnomalyReportRow.run_id == run_id)
    if mandate_id is not None:
        query = query.where(db.AnomalyReportRow.mandate_id == mandate_id)
    if action is not None:
        query = query.where(db.AnomalyReportRow.action == action)
    rows = session.scalars(query.order_by(db.AnomalyReportRow.committed_at, db.AnomalyReportRow.id).limit(limit))
    return [
        AnomalyRecord.model_validate(
            {**row.payload, "committed_at": row.committed_at, "mandate_id": row.mandate_id,
             "action_taken": row.action_taken, "revocation_id": row.revocation_id}
        )
        for row in rows
    ]
