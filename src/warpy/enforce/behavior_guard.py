"""Turn a preview into one durable admission or attributable boundary denial."""

import sqlite3

from warpy.core import ids
from warpy.core.behavior import (
    SECONDS_PER_MINUTE,
    AnomalyReport,
    BehaviorAnnotation,
    ContainmentInfo,
    evaluate_candidate,
    is_qualifying_denial,
    is_within_active_hours,
)
from warpy.core.bundle import PolicyBundle
from warpy.core.evidence import DecisionRecord
from warpy.core.state import AuthorityState
from warpy.enforce.behavior_store import (
    GuardOperation,
    append_event,
    block_and_queue,
    local_block,
    read_denials,
    read_usage,
)
from warpy.enforce.errors import Denied


def require_available(db: sqlite3.Connection, ready: bool, operation: GuardOperation) -> None:
    """Honor durable local containment before checking arguments or scope."""
    if not ready:
        raise Denied("guard_unavailable", "durable behavior state is not ready")
    block = local_block(db, operation)
    if block is not None:
        raise Denied(
            "behavior_limit", f"run {block.run_id} is locally contained",
            behavior=BehaviorAnnotation(rule="local_containment", containment=block),
        )


def check_limits(db: sqlite3.Connection, operation: GuardOperation, bundle: PolicyBundle, now: float) -> None:
    limits = operation.effective(bundle)
    result = evaluate_candidate(operation.candidate(), read_usage(db, operation, limits, now), now, effective=limits)
    if not result.allowed:
        raise Denied.from_behavior(result, enforced=operation.enforced)


def check_schedule(operation: GuardOperation, bundle: PolicyBundle, now: float) -> None:
    """Execution rechecks use the schedule only and never consume another slot."""
    limits = operation.effective(bundle)
    if not is_within_active_hours(limits.active_hours_windows, now):
        raise Denied(
            "behavior_limit", "outside configured UTC active hours",
            behavior=BehaviorAnnotation(rule="active_hours_utc", limit_source=limits.sources.get("active_hours_utc")),
        )


def record_activity(
    db: sqlite3.Connection, operation: GuardOperation, bundle: PolicyBundle, record: DecisionRecord,
    approval_hash: str | None = None,
) -> DecisionRecord:
    """Commit facts, a possible local block, and its outbox row with the verdict."""
    annotation = record.behavior or BehaviorAnnotation()
    if record.verdict == "allow":
        append_event(db, operation, record, "call" if operation.boundary == "gateway" else "read")
        return record.model_copy(update={"behavior": annotation})
    if record.reason in {"guard_unavailable", "grant_inactive", "stale_authority", "policy_unavailable"}:
        return record
    if annotation.rule == "local_containment":
        return record

    limits = operation.effective(bundle)
    approval_hash = approval_hash if record.reason == "approval_required" else None
    strikes, approval_denials = read_denials(db, operation, record.decided_at, approval_hash)
    qualifying = is_qualifying_denial(
        record.reason, policy_origin=record.policy_origin, rule=annotation.rule,
        same_op_approval_denials_in_minute=approval_denials,
    )
    if approval_hash is not None:
        append_event(db, operation, record, "approval_strike" if qualifying else "approval", approval_hash)
    elif qualifying:
        append_event(db, operation, record, "strike")

    count = strikes + int(qualifying)
    block = None
    if operation.enforced and qualifying and count >= limits.denials_per_minute:
        block = _contain(db, operation, record, annotation, count, limits.denials_per_minute)
    return record.model_copy(update={"behavior": annotation.model_copy(update={
        "strike_added": operation.enforced and qualifying, "denial_count": count,
        "denial_limit": limits.denials_per_minute, "containment": block,
    })})


def _contain(
    db: sqlite3.Connection, operation: GuardOperation, record: DecisionRecord, annotation: BehaviorAnnotation,
    count: int, limit: int,
) -> ContainmentInfo:
    trigger = annotation.rule or record.reason
    block = ContainmentInfo(
        anomaly_id=ids.new_id(ids.ANOMALY), run_id=operation.grant.run_id,
        triggered_rule=trigger, denial_count=count, denial_limit=limit, contained_at=record.decided_at,
    )
    report = AnomalyReport(
        anomaly_id=block.anomaly_id, decision_id=record.record_id, boundary_id=record.boundary_id,
        detected_at=record.decided_at, tenant=operation.grant.tenant, run_id=block.run_id,
        grant_id=operation.grant.grant_id, workflow_id=operation.root.grant_id, policy_version=record.policy_version,
        rule="denials_per_minute", action="contain", observed=count, threshold=limit,
        detail=f"{count} qualifying denials in {SECONDS_PER_MINUTE}s (last: {trigger})"[:512],
    )
    block_and_queue(db, block, report)
    return block


def retire_blocks(db: sqlite3.Connection, state: AuthorityState, boundary_id: str, tenant: str, now: float) -> None:
    """Retire only blocks whose authority has settled, retaining the outbox independently."""
    rows = db.execute(
        "SELECT run_id, workflow_id FROM local_blocks WHERE tenant = ? AND boundary_id = ?",
        (tenant, boundary_id),
    )
    for run_id, workflow_id in rows.fetchall():
        run = state.runs.get(run_id)
        root = state.grants.get(workflow_id)
        terminal = run is not None and run.tenant == tenant and run.status in {"suspended", "finished"}
        expired = root is not None and root.tenant == tenant and (root.status == "revoked" or root.expires_at <= now)
        if terminal or expired:
            db.execute(
                "DELETE FROM local_blocks WHERE tenant = ? AND boundary_id = ? AND run_id = ?",
                (tenant, boundary_id, run_id),
            )
