"""Behavior anomaly endpoints for authenticated reporters and operator inspection."""

import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException

from warpy.control import anomalies
from warpy.control.auth import OperatorIdentity, require_boundary, require_operator
from warpy.control.store import Store, get_store
from warpy.core.behavior import AnomalyRecord, AnomalyReport

router = APIRouter()
viewer = require_operator("viewer")


@router.post("/v1/anomalies")
def report_anomaly(
    body: AnomalyReport,
    store: Store = Depends(get_store),
    boundary_id: str = Depends(require_boundary),
) -> dict:
    try:
        with store.write() as session:
            row, duplicate = anomalies.ingest(session, boundary_id, body, time.time())
    except anomalies.AnomalyForbidden as exc:
        raise HTTPException(403, str(exc)) from exc
    except anomalies.AnomalyConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    return {
        "anomaly_id": row.id,
        "accepted": True,
        "duplicate": duplicate,
        "action_taken": row.action_taken,
        "run_status": row.run_status,
        "mandate_status": row.mandate_status,
        "revocation_id": row.revocation_id,
        "committed_at": row.committed_at,
    }


@router.get("/v1/anomalies")
def list_anomalies(
    tenant: str,
    run_id: str | None = None,
    mandate_id: str | None = None,
    action: Literal["flag", "contain"] | None = None,
    limit: int = 1000,
    store: Store = Depends(get_store),
    _: OperatorIdentity = Depends(viewer),
) -> list[AnomalyRecord]:
    with store.read() as session:
        return anomalies.list_records(session, tenant, run_id, mandate_id, action, max(1, min(limit, 10000)))
