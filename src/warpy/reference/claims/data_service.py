"""The claims data service: data boundary ``claims-data-1`` in front of the claims DB.

Why a separate boundary: an allowed tool call does not mean its reads are
allowed. The claims MCP server forwards the gateway's operation credential here,
and this service decides every protected read again, under the exact grant in
that credential (CONTRACTS §6), using ``warpy.enforce.data.ReadDecider``.

On allow it:
  1. records a read binding (tenant, grant, read operation, parent operation,
     request digest, backend identity, expiry) in its own SQLite file, which is
     kept apart from the claims tables on purpose: the backend route never sees it;
  2. runs the parameterized query from ``build_select`` against the claims DB, so
     the row filter and the purpose masks are applied IN the SQL and unmasked
     values never leave the database;
  3. writes a ``confirmed`` outcome with the receipt (query ID, row count),
     linked to the read operation and, through it, to the tool operation.
On deny it answers ``403`` with the reason. The decision record (allow or deny) is
written durably by ReadDecider before anything else happens.

It also serves the *legacy shared-key route* that warpy is replacing:
``GET /legacy/claims/{case_id}`` with ``X-Claims-Api-Key`` returns the unmasked row
while ``legacy_enabled`` is true. ``POST /admin/cutover`` (operator token) turns it
off; afterwards the route answers ``401``, which ``warpy cutover verify`` checks.
"""

import hmac
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from warpy.core import ids
from warpy.core.canonical import digest
from warpy.core.evidence import Outcome
from warpy.enforce.auth import JwksCache, boundary_assertion
from warpy.enforce.data import ReadDecider, ReadRequest, build_select
from warpy.enforce.evidence_log import EvidenceLog, EvidenceWriteError
from warpy.enforce.policy import LocalPolicyEngine, PolicyEngine
from warpy.enforce.replica import Replica

log = logging.getLogger(__name__)

BINDINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS read_bindings (
    read_operation_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, grant_id TEXT NOT NULL,
    parent_operation_id TEXT, request_digest TEXT, backend_identity TEXT,
    expires_at REAL, created_at REAL);
"""


class DataServiceSettings(BaseModel):
    """Configuration for one claims data service."""

    control_url: str
    key_pem: str  # this boundary's key (registered via POST /v1/boundaries)
    db_path: str  # the claims business DB
    shared_api_key: str  # the legacy shared credential being retired
    boundary_id: str = "claims-data-1"
    audience: str = "claims-data"
    gateway_ids: list[str] = ["gateway-1"]  # boundaries allowed to mint operation credentials
    log_path: str = ".warpy/claims-data-1.log.db"
    bindings_path: str = ".warpy/claims-data-1.bindings.db"
    legacy_enabled: bool = True
    admin_tokens: list[str] = ["dev-responder"]  # operator tokens allowed to run the cutover
    lease_seconds: float = 10.0


def create_app(
    settings: DataServiceSettings,
    *,
    replica: Replica | None = None,
    engine: PolicyEngine | None = None,
    evidence_log: EvidenceLog | None = None,
    boundary_jwks=None,
) -> FastAPI:
    """Build the data service. Parts passed in (for tests) are used as-is and not started or stopped."""
    owns_replica, owns_log = replica is None, evidence_log is None
    replica = replica or Replica(settings.control_url, settings.boundary_id, settings.key_pem, settings.lease_seconds)
    evidence = evidence_log or EvidenceLog(settings.log_path)
    boundary_jwks = boundary_jwks or JwksCache(f"{settings.control_url.rstrip('/')}/v1/boundaries/jwks")
    decider = ReadDecider(settings.boundary_id, replica, engine or LocalPolicyEngine(), evidence, boundary_jwks,
                          audience=settings.audience, gateway_ids=settings.gateway_ids)
    Path(settings.bindings_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(settings.bindings_path) as conn:
        conn.executescript(BINDINGS_SCHEMA)
    legacy = {"enabled": settings.legacy_enabled}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if owns_replica:
            replica.start()
        if owns_log:
            evidence.start_exporter(settings.control_url, lambda: boundary_assertion(settings.boundary_id, settings.key_pem))
        yield
        if owns_replica:
            replica.stop()
        if owns_log:
            evidence.close()

    app = FastAPI(title="claims data service", lifespan=lifespan)

    def outcome(read_operation_id: str, tenant: str, status: str, detail: dict, receipt: dict | None = None) -> None:
        evidence.add_outcome(Outcome(
            outcome_id=ids.new_id("out"), tenant=tenant, boundary_id=settings.boundary_id,
            operation_id=read_operation_id, status=status, at=time.time(), detail=detail, receipt=receipt,
        ))

    @app.post("/v1/read")
    def read(body: ReadRequest, authorization: str | None = Header(default=None)) -> JSONResponse:
        credential = authorization.removeprefix("Bearer ").strip() if authorization and authorization.startswith("Bearer ") else None
        decision = decider.decide(credential, body)
        if not decision.allowed:
            return JSONResponse({"error": "denied", "reason": decision.reason, "detail": decision.detail,
                                 "read_operation_id": decision.read_operation_id}, status_code=403)
        op, read_op = decision.op, decision.read_operation_id
        try:
            # Bind this read to its grant before touching data (fail closed if we cannot).
            with sqlite3.connect(settings.bindings_path) as conn:
                conn.execute("INSERT INTO read_bindings VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                    read_op, op.tenant, op.grant_id, op.operation_id, digest(body.model_dump()),
                    f"warpy-read:{op.tenant}:{op.grant_id}:{read_op}", float(op.exp), time.time(),
                ))
            sql, params = build_select(decision.dataset, decision.restrictions)
            with sqlite3.connect(settings.db_path) as conn:
                conn.row_factory = sqlite3.Row
                rows = [dict(row) for row in conn.execute(sql, params).fetchall()]
        except (sqlite3.Error, ValueError) as exc:
            _record_failure(outcome, read_op, op.tenant, str(exc))
            raise HTTPException(status_code=503, detail=f"read failed after the decision: {exc}") from exc
        receipt = {
            "read_operation_id": read_op, "parent_operation_id": op.operation_id, "query_id": ids.new_id("q"),
            "dataset": body.dataset, "row_count": len(rows), "masked_fields": sorted(decision.restrictions.get("masks", {})),
            "decided_at": decision.record.decided_at,
        }
        try:
            outcome(read_op, op.tenant, "confirmed", {}, receipt)
        except EvidenceWriteError as exc:
            # The rows were read but we cannot prove it: do not hand them out.
            raise HTTPException(status_code=503, detail=f"evidence_unavailable: {exc}") from exc
        return JSONResponse({"rows": rows, "receipt": receipt})

    @app.get("/legacy/claims/{case_id}")
    def legacy_claim(case_id: str, x_claims_api_key: str | None = Header(default=None)) -> dict:
        """The shared-credential route being retired: unattributable, unmasked."""
        if not legacy["enabled"]:
            raise HTTPException(status_code=401, detail="shared claims API key retired at cutover")
        if not x_claims_api_key or not hmac.compare_digest(x_claims_api_key, settings.shared_api_key):
            raise HTTPException(status_code=401, detail="invalid shared claims API key")
        with sqlite3.connect(settings.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM claims WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"no claim {case_id}")
        return dict(row)

    @app.post("/admin/cutover")
    def cutover(authorization: str | None = Header(default=None)) -> dict:
        """Retire the shared-key route. Needs one of the configured operator tokens."""
        token = authorization.removeprefix("Bearer ").strip() if authorization else ""
        if not any(hmac.compare_digest(token, allowed) for allowed in settings.admin_tokens):
            raise HTTPException(status_code=403, detail="operator token required")
        legacy["enabled"] = False
        return {"legacy_enabled": False}

    @app.get("/healthz")
    def healthz() -> dict:
        checkpoint = replica.checkpoint()
        return {"ok": True, "seq": checkpoint.seq, "lease_until": checkpoint.lease_until, "fresh": checkpoint.fresh,
                "policy_versions": replica.policy_versions(), "legacy_enabled": legacy["enabled"]}

    return app


def _record_failure(outcome, read_operation_id: str, tenant: str, error: str) -> None:
    """Best effort: record that an allowed read failed. If even that fails, the 503 still stands."""
    try:
        outcome(read_operation_id, tenant, "failed", {"error": error})
    except EvidenceWriteError as exc:
        # The caller still answers 503; the missing receipt stays visible in `warpy trace`.
        log.warning("could not record failed read %s: %s", read_operation_id, exc)
