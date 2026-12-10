"""Authorize each claims read and run it in Trino with an exact, signed identity.

The read boundary checks Warpy authority before issuing a Trino statement.
Native Ranger filters and masks rows, and the returned Trino query ID proves
which statement produced the result.
"""

import hmac
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from warpy.core import ids
from warpy.core.evidence import Outcome
from warpy.enforce.auth import JwksCache, boundary_assertion
from warpy.enforce.data import ReadDecider, ReadRequest
from warpy.enforce.errors import Denied
from warpy.enforce.evidence_log import EvidenceLog, EvidenceWriteError
from warpy.enforce.replica import Replica
from warpy.ranger.pdp import RangerPdpClient
from warpy.reference.claims.trino_reader import TrinoReadError, TrinoReader

log = logging.getLogger(__name__)


class DataServiceSettings(BaseModel):
    """Configuration for one claims data service."""

    control_url: str
    key_pem: str
    db_path: str  # SQLite file used by the optional legacy cutover exercise.
    shared_api_key: str
    boundary_id: str = "claims-data-1"
    audience: str = "claims-data"
    gateway_ids: list[str] = ["gateway-1"]
    log_path: str = ".warpy/claims-data-1.log.db"
    legacy_enabled: bool = False
    admin_tokens: list[str] = []
    lease_seconds: float = 10.0
    ranger_pdp_url: str | None = None
    ranger_pdp_bearer_token: str | None = None


def create_app(
    settings: DataServiceSettings,
    *,
    reader: TrinoReader,
    replica: Replica | None = None,
    engine: RangerPdpClient | None = None,
    evidence_log: EvidenceLog | None = None,
    boundary_jwks: Any = None,
) -> FastAPI:
    """Build a read boundary using the configured Ranger PDP and Trino reader."""
    owns_replica = replica is None
    owns_log = evidence_log is None
    owns_policy_client = engine is None
    if engine is None:
        if not settings.ranger_pdp_url:
            raise ValueError("the data boundary requires a Ranger PDP URL")
        engine = RangerPdpClient(settings.ranger_pdp_url, bearer_token=settings.ranger_pdp_bearer_token)
    replica = replica or Replica(settings.control_url, settings.boundary_id, settings.key_pem, settings.lease_seconds)
    evidence = evidence_log or EvidenceLog(settings.log_path)
    boundary_jwks = boundary_jwks or JwksCache(f"{settings.control_url.rstrip('/')}/v1/boundaries/jwks")
    decider = ReadDecider(settings.boundary_id, replica, engine, evidence, boundary_jwks,
                          audience=settings.audience, gateway_ids=settings.gateway_ids)
    replica.add_revoked_listener(reader.revoke)
    with sqlite3.connect(settings.db_path) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS legacy_cutover (retired INTEGER PRIMARY KEY CHECK (retired = 1))")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if owns_replica:
            replica.start()
        if owns_log:
            def assertion() -> str:
                return boundary_assertion(settings.boundary_id, settings.key_pem)

            evidence.start_exporter(settings.control_url, assertion)
            evidence.start_anomaly_reporter(settings.control_url, assertion)
        try:
            yield
        finally:
            if owns_replica:
                replica.stop()
            if owns_log:
                evidence.close()
            if owns_policy_client:
                engine.close()

    app = FastAPI(title="claims data service", lifespan=lifespan)

    def outcome(read_operation_id: str, tenant: str, status: str, detail: dict, receipt: dict | None = None) -> None:
        evidence.add_outcome(Outcome(
            outcome_id=ids.new_id("out"), tenant=tenant, boundary_id=settings.boundary_id,
            operation_id=read_operation_id, status=status, at=time.time(), detail=detail, receipt=receipt,
        ))

    def record_failure(read_operation_id: str, tenant: str, reason: str) -> None:
        try:
            outcome(read_operation_id, tenant, "failed", {"reason": reason})
        except EvidenceWriteError:
            log.warning("could not record failed read %s", read_operation_id)

    @app.post("/v1/read")
    def read(body: ReadRequest, authorization: str | None = Header(default=None)) -> JSONResponse:
        credential = authorization.removeprefix("Bearer ").strip() if authorization and authorization.startswith("Bearer ") else None
        decision = decider.decide(credential, body)
        read_id = decision.read_operation_id
        if not decision.allowed:
            return _denied(read_id, decision.reason, decision.detail, **decision.error_fields)
        op = decision.op

        def check_before_query() -> None:
            decider.check_before_read(decision)

        try:
            bundle = decider.check_before_read(decision)
            result = reader.read(body, decision, bundle, check_before_query)
        except Denied as denied:
            record_failure(read_id, op.tenant, denied.reason)
            return _denied(read_id, denied.reason, denied.detail, **denied.error_fields)
        except TrinoReadError as exc:
            record_failure(read_id, op.tenant, "upstream_error")
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        receipt = {
            "read_operation_id": read_id, "parent_operation_id": op.operation_id, "query_id": result.query_id,
            "dataset": body.dataset, "row_count": len(result.rows),
            "masked_fields": sorted(decision.restrictions.get("masks", {})),
            "decided_at": decision.record.decided_at,
        }
        try:
            outcome(read_id, op.tenant, "confirmed", {}, receipt)
        except EvidenceWriteError as exc:
            raise HTTPException(status_code=503, detail="evidence_unavailable") from exc
        return JSONResponse({"rows": result.rows, "receipt": receipt})

    def legacy_enabled(connection: sqlite3.Connection) -> bool:
        return settings.legacy_enabled and connection.execute("SELECT 1 FROM legacy_cutover").fetchone() is None

    @app.get("/legacy/claims/{case_id}")
    def legacy_claim(case_id: str, x_claims_api_key: str | None = Header(default=None)) -> dict:
        """Expose the old credential only for the opt-in reference cutover exercise."""
        if not x_claims_api_key or not hmac.compare_digest(x_claims_api_key, settings.shared_api_key):
            raise HTTPException(status_code=401, detail="invalid shared claims API key")
        with sqlite3.connect(settings.db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not legacy_enabled(connection):
                raise HTTPException(status_code=401, detail="shared claims API key retired at cutover")
            connection.row_factory = sqlite3.Row
            row = connection.execute("SELECT * FROM claims WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="no claim")
        return dict(row)

    @app.post("/admin/cutover")
    def cutover(authorization: str | None = Header(default=None)) -> dict:
        """Retire the reference shared key durably."""
        token = authorization.removeprefix("Bearer ").strip() if authorization else ""
        if not any(hmac.compare_digest(token, allowed) for allowed in settings.admin_tokens):
            raise HTTPException(status_code=403, detail="operator token required")
        with sqlite3.connect(settings.db_path) as connection:
            connection.execute("INSERT OR IGNORE INTO legacy_cutover VALUES (1)")
        return {"legacy_enabled": False}

    @app.get("/healthz")
    def healthz() -> dict:
        checkpoint = replica.checkpoint()
        with sqlite3.connect(settings.db_path) as connection:
            legacy = legacy_enabled(connection)
        return {"ok": True, "seq": checkpoint.seq, "lease_until": checkpoint.lease_until, "fresh": checkpoint.fresh,
                "policy_versions": replica.policy_versions(), "legacy_enabled": legacy}

    return app


def _denied(read_id: str, reason: str, detail: str, **fields: object) -> JSONResponse:
    return JSONResponse(
        {"error": "denied", "reason": reason, "detail": detail, "read_operation_id": read_id, **fields},
        status_code=403,
    )
