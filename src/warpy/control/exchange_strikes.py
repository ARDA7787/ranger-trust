"""Persist child exchange denials before returning an OAuth error to the caller."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warpy.control import anomalies, db
from warpy.core import ids
from warpy.core.behavior import SECONDS_PER_MINUTE, AnomalyReport, effective_behavior
from warpy.core.bundle import PolicyBundle


def record_denial(session: Session, parent: db.Grant, bundle: PolicyBundle, reason: str, now: float) -> None:
    """Count a qualifying denial of a verified active parent in a serialized write."""
    settings = effective_behavior(bundle, purpose=parent.purpose, mandate_id=parent.mandate_id)
    exchange_id = ids.new_id(ids.OPERATION)
    session.add(db.ExchangeStrike(exchange_id=exchange_id, tenant=parent.tenant, run_id=parent.run_id, event_at=now))
    count = session.scalar(
        select(func.count()).select_from(db.ExchangeStrike).where(
            db.ExchangeStrike.tenant == parent.tenant,
            db.ExchangeStrike.run_id == parent.run_id,
            db.ExchangeStrike.event_at > now - SECONDS_PER_MINUTE,
            db.ExchangeStrike.event_at <= now,
        )
    )
    if count is None or count < settings.denials_per_minute:
        return

    run = session.get_one(db.Run, parent.run_id)
    report = AnomalyReport(
        anomaly_id=ids.new_id(ids.ANOMALY),
        decision_id=exchange_id,
        boundary_id="control",
        detected_at=now,
        tenant=parent.tenant,
        run_id=run.id,
        grant_id=parent.id,
        workflow_id=parent.root_id,
        policy_version=bundle.version,
        rule="denials_per_minute",
        action="contain",
        observed=count,
        threshold=settings.denials_per_minute,
        detail=f"{count} qualifying child exchange denials in 60s (last: {reason})",
    )
    anomalies.persist(session, report, parent, run, now)
