"""Database tables for warpy-control (SQLAlchemy 2 ORM).

SQLite is the default (one file, WAL mode, foreign keys on); Postgres works with
the same code. Every tenant-scoped table has a ``tenant`` column and every query
on it filters by tenant. Boundaries and evidence checkpoints are shared by all
tenants (one gateway serves many tenants), so they have no tenant column.

Times are unix seconds (floats), like the core types. Object IDs are globally
unique strings, because AuthorityState keys grants, runs, principals and so on by
ID alone.
"""

from pathlib import Path

from sqlalchemy import JSON, Float, ForeignKey, Index, Integer, String, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


# --- Registry -------------------------------------------------------------------


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    created_at: Mapped[float] = mapped_column(Float)


class Principal(Base):
    __tablename__ = "principals"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String, default="person")
    groups: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String, default="active")


class AgentDefinition(Base):
    __tablename__ = "agent_definitions"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    owner: Mapped[str] = mapped_column(String)


class AgentVersion(Base):
    __tablename__ = "agent_versions"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agent_definitions.id"))
    digest: Mapped[str] = mapped_column(String)


class Deployment(Base):
    __tablename__ = "deployments"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agent_definitions.id"))
    version_id: Mapped[str] = mapped_column(ForeignKey("agent_versions.id"))
    jwk: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String, default="active")
    last_seen: Mapped[float | None] = mapped_column(Float, nullable=True)


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    deployment_id: Mapped[str] = mapped_column(ForeignKey("deployments.id"), index=True)
    parent_run_id: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, default="active")
    created_at: Mapped[float] = mapped_column(Float)


class Issuer(Base):
    """A trusted business system (signs task assertions) for one tenant."""

    __tablename__ = "issuers"
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    id: Mapped[str] = mapped_column(String, primary_key=True)
    jwks: Mapped[dict] = mapped_column(JSON)


class Boundary(Base):
    """An enforcement boundary (gateway or data service). Shared by all tenants."""

    __tablename__ = "boundaries"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    kind: Mapped[str] = mapped_column(String)
    jwk: Mapped[dict] = mapped_column(JSON)
    last_ack_seq: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_ack_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    policy_versions: Mapped[dict] = mapped_column(JSON, default=dict)
    lease_until: Mapped[float | None] = mapped_column(Float, nullable=True)
    clock_offset_ms: Mapped[float | None] = mapped_column(Float, nullable=True)


class BoundaryAck(Base):
    __tablename__ = "boundary_acks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    boundary_id: Mapped[str] = mapped_column(ForeignKey("boundaries.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer, index=True)
    acked_at: Mapped[float] = mapped_column(Float)
    policy_versions: Mapped[dict] = mapped_column(JSON, default=dict)
    lease_until: Mapped[float | None] = mapped_column(Float, nullable=True)
    clock_offset_ms: Mapped[float | None] = mapped_column(Float, nullable=True)


class UsedJti(Base):
    """Assertion IDs already seen, kept until the assertion expires (replay protection)."""

    __tablename__ = "used_jtis"
    key: Mapped[str] = mapped_column(String, primary_key=True)  # "<issuer>|<jti>"
    expires_at: Mapped[float] = mapped_column(Float, index=True)


# --- Authorization ------------------------------------------------------------


class Purpose(Base):
    __tablename__ = "purposes"
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    name: Mapped[str] = mapped_column(String, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    status: Mapped[str] = mapped_column(String, default="active")
    definition: Mapped[dict] = mapped_column(JSON)


class Mandate(Base):
    __tablename__ = "mandates"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    deployment_id: Mapped[str] = mapped_column(String)
    purpose: Mapped[str] = mapped_column(String)
    department: Mapped[str] = mapped_column(String)
    sponsor: Mapped[str] = mapped_column(String)
    scope: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String, default="active")


class Grant(Base):
    __tablename__ = "grants"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("grants.id"), nullable=True, index=True)
    root_id: Mapped[str] = mapped_column(String, index=True)
    depth: Mapped[int] = mapped_column(Integer, default=0)
    subject: Mapped[str] = mapped_column(String, index=True)
    mandate_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    deployment_id: Mapped[str] = mapped_column(ForeignKey("deployments.id"), index=True)
    # unique: one grant per run. This is what stops two callers pooling grants.
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), unique=True)
    purpose: Mapped[str] = mapped_column(String)
    purpose_version: Mapped[int] = mapped_column(Integer)
    scope: Mapped[dict] = mapped_column(JSON)
    issued_at: Mapped[float] = mapped_column(Float)
    expires_at: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String, default="active")
    revoked_at: Mapped[float | None] = mapped_column(Float, nullable=True)


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    op_hash: Mapped[str] = mapped_column(String, index=True)
    approver: Mapped[str] = mapped_column(String)
    expires_at: Mapped[float] = mapped_column(Float)
    created_at: Mapped[float] = mapped_column(Float)


class OutboxEvent(Base):
    """The ordered change stream. Store.write serializes allocation through commit."""

    __tablename__ = "outbox_events"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant: Mapped[str] = mapped_column(String, index=True)
    type: Mapped[str] = mapped_column(String)
    at: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class Revocation(Base):
    __tablename__ = "revocations"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    committed_at: Mapped[float] = mapped_column(Float)
    reason: Mapped[str] = mapped_column(String)
    requested_by: Mapped[str] = mapped_column(String)
    target: Mapped[str] = mapped_column(String)  # e.g. "grant:grt_...", "subject:maya"
    grant_ids: Mapped[list] = mapped_column(JSON)


class PolicyBundleRow(Base):
    __tablename__ = "policy_bundles"
    tenant: Mapped[str] = mapped_column(String, primary_key=True)
    version: Mapped[str] = mapped_column(String, primary_key=True)
    # proposed -> approved -> active -> paused -> superseded
    status: Mapped[str] = mapped_column(String, default="proposed")
    author: Mapped[str] = mapped_column(String)
    approver: Mapped[str | None] = mapped_column(String, nullable=True)
    bundle: Mapped[dict] = mapped_column(JSON)
    proposed_at: Mapped[float] = mapped_column(Float)
    approved_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    activated_at: Mapped[float | None] = mapped_column(Float, nullable=True)


# --- Evidence -----------------------------------------------------------------


class AnomalyReportRow(Base):
    """Store the original report plus its outcome so retries return the same answer."""

    __tablename__ = "anomaly_reports"
    __table_args__ = (Index("ix_anomaly_reports_tenant_order", "tenant", "committed_at", "id"),)
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"))
    mandate_id: Mapped[str | None] = mapped_column(ForeignKey("mandates.id"))
    action: Mapped[str] = mapped_column(String)
    committed_at: Mapped[float] = mapped_column(Float)
    payload: Mapped[dict] = mapped_column(JSON)
    action_taken: Mapped[str] = mapped_column(String)
    run_status: Mapped[str] = mapped_column(String)
    mandate_status: Mapped[str | None] = mapped_column(String)
    revocation_id: Mapped[str | None] = mapped_column(ForeignKey("revocations.id"))


class MandateContainment(Base):
    """One containment timestamp per run, regardless of the number of reporting boundaries."""

    __tablename__ = "mandate_containments"
    __table_args__ = (Index("ix_mandate_containments_window", "tenant", "mandate_id", "committed_at"),)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    mandate_id: Mapped[str] = mapped_column(ForeignKey("mandates.id"), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), primary_key=True)
    committed_at: Mapped[float] = mapped_column(Float)


class ExchangeStrike(Base):
    """One qualifying failed child exchange attributed to the parent run."""

    __tablename__ = "exchange_strikes"
    __table_args__ = (Index("ix_exchange_strikes_window", "tenant", "run_id", "event_at"),)
    exchange_id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"))
    event_at: Mapped[float] = mapped_column(Float)


class EvidenceRecord(Base):
    """One DecisionRecord. ``ingest_seq``/``store_hash`` form the store's own chain,
    in ingest order, so a deleted or edited row breaks it (checked against checkpoints)."""

    __tablename__ = "evidence_records"
    ingest_seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    record_id: Mapped[str] = mapped_column(String, unique=True)
    tenant: Mapped[str] = mapped_column(String, index=True)
    boundary_id: Mapped[str] = mapped_column(String, index=True)
    operation_id: Mapped[str] = mapped_column(String, index=True)
    parent_operation_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    grant_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    verdict: Mapped[str] = mapped_column(String)
    decided_at: Mapped[float] = mapped_column(Float)
    record: Mapped[dict] = mapped_column(JSON)
    store_hash: Mapped[str] = mapped_column(String)
    ingested_at: Mapped[float] = mapped_column(Float)


class EvidenceOutcome(Base):
    __tablename__ = "evidence_outcomes"
    outcome_id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(String, index=True)
    boundary_id: Mapped[str] = mapped_column(String)
    operation_id: Mapped[str] = mapped_column(String, index=True)
    status: Mapped[str] = mapped_column(String)
    at: Mapped[float] = mapped_column(Float)
    outcome: Mapped[dict] = mapped_column(JSON)
    ingested_at: Mapped[float] = mapped_column(Float)


class EvidenceCheckpoint(Base):
    __tablename__ = "evidence_checkpoints"
    checkpoint_id: Mapped[str] = mapped_column(String, primary_key=True)
    count: Mapped[int] = mapped_column(Integer)
    head_hash: Mapped[str] = mapped_column(String)
    signed_at: Mapped[float] = mapped_column(Float)
    signature: Mapped[str] = mapped_column(String)
    public_key: Mapped[str] = mapped_column(String)


class EvidenceAccess(Base):
    __tablename__ = "evidence_access_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    who: Mapped[str] = mapped_column(String)
    what: Mapped[str] = mapped_column(String)
    tenant: Mapped[str | None] = mapped_column(String, nullable=True)
    at: Mapped[float] = mapped_column(Float)


# --- Discovery ----------------------------------------------------------------


class Sighting(Base):
    __tablename__ = "sightings"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(String, index=True)
    boundary_id: Mapped[str] = mapped_column(String)
    source: Mapped[str] = mapped_column(String)
    kind: Mapped[str] = mapped_column(String)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    at: Mapped[float] = mapped_column(Float)


class Route(Base):
    __tablename__ = "routes"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String)
    target: Mapped[str] = mapped_column(String)
    credential: Mapped[str] = mapped_column(String)
    coverage: Mapped[str] = mapped_column(String)
    evidence: Mapped[str] = mapped_column(String, default="")


class RuntimeEvent(Base):
    __tablename__ = "runtime_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant: Mapped[str] = mapped_column(String, index=True)
    deployment_id: Mapped[str] = mapped_column(String, index=True)
    run_id: Mapped[str] = mapped_column(String, index=True)
    type: Mapped[str] = mapped_column(String)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    at: Mapped[float] = mapped_column(Float)


def make_engine(database_url: str) -> Engine:
    """Create the engine and all tables. SQLite gets WAL mode and foreign keys."""
    is_sqlite = database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
    engine = create_engine(database_url, connect_args=connect_args)
    if is_sqlite:
        database_file = engine.url.database
        if database_file and database_file != ":memory:":
            Path(database_file).parent.mkdir(parents=True, exist_ok=True)

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA synchronous=FULL")
            cursor.close()

    Base.metadata.create_all(engine)
    return engine
