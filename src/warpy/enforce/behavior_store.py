"""Store indexed behavior accounting facts beside the sealed decisions they describe.

A caller holds the evidence lock for each access and owns the transaction for
every mutation. The durable facts are the accounting source, so restart needs
no in-memory counters or time-based backfill.
"""

import sqlite3
from dataclasses import dataclass
from typing import Literal

from warpy.core.behavior import (
    SECONDS_PER_HOUR,
    SECONDS_PER_MINUTE,
    AnomalyReport,
    BehaviorCandidate,
    ContainmentInfo,
    EffectiveBehavior,
    UsageSnapshot,
    effective_behavior,
    utc_day,
)
from warpy.core.bundle import PolicyBundle
from warpy.core.evidence import DecisionRecord
from warpy.core.state import GrantState

SCHEMA = """
CREATE TABLE IF NOT EXISTS behavior_events (
    record_id TEXT PRIMARY KEY REFERENCES records(record_id) DEFERRABLE INITIALLY DEFERRED,
    tenant TEXT NOT NULL,
    boundary_id TEXT NOT NULL,
    enforced INTEGER NOT NULL,
    run_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    mandate_id TEXT,
    utc_day TEXT,
    tool TEXT NOT NULL,
    resource TEXT,
    issuing_gateway TEXT,
    parent_operation_id TEXT,
    event_at REAL NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('call', 'read', 'approval', 'strike', 'approval_strike')),
    approval_hash TEXT
);
CREATE INDEX IF NOT EXISTS behavior_call_minute
    ON behavior_events (tenant, boundary_id, enforced, run_id, event_at) WHERE kind = 'call';
CREATE INDEX IF NOT EXISTS behavior_tool_hour
    ON behavior_events (tenant, boundary_id, enforced, run_id, tool, event_at) WHERE kind = 'call';
CREATE INDEX IF NOT EXISTS behavior_workflow
    ON behavior_events (tenant, boundary_id, enforced, workflow_id, resource) WHERE kind = 'call';
CREATE INDEX IF NOT EXISTS behavior_mandate_day
    ON behavior_events (tenant, boundary_id, enforced, mandate_id, utc_day) WHERE kind = 'call';
CREATE INDEX IF NOT EXISTS behavior_read_operation
    ON behavior_events (tenant, boundary_id, enforced, issuing_gateway, parent_operation_id) WHERE kind = 'read';
CREATE INDEX IF NOT EXISTS behavior_strikes
    ON behavior_events (tenant, boundary_id, enforced, run_id, event_at) WHERE kind IN ('strike', 'approval_strike');
CREATE INDEX IF NOT EXISTS behavior_approval
    ON behavior_events (tenant, boundary_id, enforced, run_id, approval_hash, event_at)
    WHERE kind IN ('approval', 'approval_strike');
CREATE TABLE IF NOT EXISTS local_blocks (
    tenant TEXT NOT NULL,
    boundary_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    decision_id TEXT NOT NULL REFERENCES records(record_id) DEFERRABLE INITIALLY DEFERRED,
    body TEXT NOT NULL,
    PRIMARY KEY (tenant, boundary_id, run_id)
);
CREATE TABLE IF NOT EXISTS anomaly_outbox (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    anomaly_id TEXT NOT NULL UNIQUE,
    decision_id TEXT NOT NULL REFERENCES records(record_id) DEFERRABLE INITIALLY DEFERRED,
    body TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS anomaly_pending ON anomaly_outbox (quarantined, position);
"""


@dataclass(frozen=True)
class GuardOperation:
    """Authenticated accounting identity derived from the current grant chain."""

    boundary: Literal["gateway", "data"]
    boundary_id: str
    chain: list[GrantState]
    tool: str
    enforced: bool = True
    resource: str | None = None
    issuing_gateway: str | None = None
    parent_operation_id: str | None = None

    @property
    def grant(self) -> GrantState:
        return self.chain[0]

    @property
    def root(self) -> GrantState:
        return self.chain[-1]

    def effective(self, bundle: PolicyBundle) -> EffectiveBehavior:
        return effective_behavior(
            bundle, purpose=self.grant.purpose, purpose_version=self.grant.purpose_version,
            mandate_id=self.root.mandate_id, tool=self.tool,
        )

    def candidate(self) -> BehaviorCandidate:
        return BehaviorCandidate(
            boundary=self.boundary, tenant=self.grant.tenant, purpose=self.grant.purpose,
            purpose_version=self.grant.purpose_version, mandate_id=self.root.mandate_id,
            tool=self.tool, resource=self.resource,
        )


def read_usage(
    db: sqlite3.Connection, operation: GuardOperation, limits: EffectiveBehavior, now: float,
) -> UsageSnapshot:
    """Reconstruct usage by contractual key and event time from committed facts."""
    key = (operation.grant.tenant, operation.boundary_id, operation.enforced)
    if operation.boundary == "data":
        return UsageSnapshot(reads_in_operation=_count(
            db, "kind = 'read' AND issuing_gateway = ? AND parent_operation_id = ?",
            (*key, operation.issuing_gateway, operation.parent_operation_id),
        ))
    calls, distinct, seen = db.execute(
        """SELECT COUNT(*), COUNT(DISTINCT resource), COALESCE(MAX(resource = ?), 0)
        FROM behavior_events WHERE kind = 'call' AND tenant = ? AND boundary_id = ?
        AND enforced = ? AND workflow_id = ?""",
        (operation.resource, *key, operation.root.grant_id),
    ).fetchone()
    hour_calls = 0
    if limits.tool_calls_per_hour is not None:
        hour_calls = _count(
            db, "kind = 'call' AND run_id = ? AND tool = ? AND event_at > ? AND event_at <= ?",
            (*key, operation.grant.run_id, operation.tool, now - SECONDS_PER_HOUR, now),
        )
    mandate_calls = 0
    if limits.calls_per_day is not None and operation.root.mandate_id is not None:
        mandate_calls = _count(
            db, "kind = 'call' AND mandate_id = ? AND utc_day = ?",
            (*key, operation.root.mandate_id, utc_day(now)),
        )
    return UsageSnapshot(
        calls_in_minute=_count(
            db, "kind = 'call' AND run_id = ? AND event_at > ? AND event_at <= ?",
            (*key, operation.grant.run_id, now - SECONDS_PER_MINUTE, now),
        ),
        calls_in_workflow=calls, distinct_resources_in_workflow=distinct, resource_seen=bool(seen),
        tool_calls_in_hour=hour_calls, mandate_calls_today=mandate_calls,
    )


def read_denials(
    db: sqlite3.Connection, operation: GuardOperation, now: float, approval_hash: str | None,
) -> tuple[int, int]:
    key = (operation.grant.tenant, operation.boundary_id, operation.enforced, operation.grant.run_id)
    window = now - SECONDS_PER_MINUTE, now
    strikes = _count(
        db, "kind IN ('strike', 'approval_strike') AND run_id = ? AND event_at > ? AND event_at <= ?",
        (*key, *window),
    )
    approvals = 0
    if approval_hash is not None:
        approvals = _count(
            db, """kind IN ('approval', 'approval_strike') AND run_id = ? AND approval_hash = ?
            AND event_at > ? AND event_at <= ?""",
            (*key, approval_hash, *window),
        )
    return strikes, approvals


def _count(db: sqlite3.Connection, filters: str, params: tuple) -> int:
    # Filters are static query fragments from the methods above.
    return db.execute(
        f"SELECT COUNT(*) FROM behavior_events WHERE tenant = ? AND boundary_id = ? AND enforced = ? AND {filters}",
        params,
    ).fetchone()[0]


def append_event(
    db: sqlite3.Connection, operation: GuardOperation, record: DecisionRecord, kind: str,
    approval_hash: str | None = None,
) -> None:
    db.execute(
        """INSERT INTO behavior_events
        (record_id, tenant, boundary_id, enforced, run_id, workflow_id, mandate_id, utc_day, tool,
        resource, issuing_gateway, parent_operation_id, event_at, kind, approval_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            record.record_id, operation.grant.tenant, operation.boundary_id, operation.enforced,
            operation.grant.run_id, operation.root.grant_id, operation.root.mandate_id,
            utc_day(record.decided_at) if operation.root.mandate_id is not None else None,
            operation.tool, operation.resource, operation.issuing_gateway, operation.parent_operation_id,
            record.decided_at, kind, approval_hash,
        ),
    )


def local_block(db: sqlite3.Connection, operation: GuardOperation) -> ContainmentInfo | None:
    if not operation.enforced:
        return None
    for grant in operation.chain:
        row = db.execute(
            "SELECT body FROM local_blocks WHERE tenant = ? AND boundary_id = ? AND run_id = ?",
            (grant.tenant, operation.boundary_id, grant.run_id),
        ).fetchone()
        if row is not None:
            return ContainmentInfo.model_validate_json(row[0])
    return None


def block_and_queue(db: sqlite3.Connection, containment: ContainmentInfo, report: AnomalyReport) -> None:
    db.execute(
        """INSERT INTO local_blocks (tenant, boundary_id, run_id, workflow_id, decision_id, body)
        VALUES (?, ?, ?, ?, ?, ?)""",
        (report.tenant, report.boundary_id, report.run_id, report.workflow_id,
         report.decision_id, containment.model_dump_json()),
    )
    db.execute(
        "INSERT INTO anomaly_outbox (anomaly_id, decision_id, body) VALUES (?, ?, ?)",
        (report.anomaly_id, report.decision_id, report.model_dump_json()),
    )
