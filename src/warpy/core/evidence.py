"""Decision records, outcomes and the hash chain.

Every enforcement boundary writes a DecisionRecord durably BEFORE it dispatches a
tool call or runs a protected read. What happens afterwards (dispatched,
confirmed, failed, outcome unknown, cancelled) is appended as Outcome rows that
point at the same ``operation_id``. Nothing is sampled.

Records are hash-chained: each record stores the hash of the previous record at
the same boundary, so a deleted or edited record breaks the chain.
"""

from typing import Literal

from pydantic import BaseModel, Field

from warpy.core.behavior import BehaviorAnnotation
from warpy.core.bundle import PolicyOrigin
from warpy.core.canonical import digest

GENESIS_HASH = "sha256:" + "0" * 64

Verdict = Literal["allow", "deny"]
Coverage = Literal["enforced", "observable", "unknown"]
OutcomeStatus = Literal["dispatched", "confirmed", "failed", "outcome_unknown", "cancelled", "cancel_failed"]


class AuthorityCheckpoint(BaseModel):
    """What the boundary knew when it decided: replica position and lease."""

    seq: int
    lease_until: float
    fresh: bool


class DecisionRecord(BaseModel):
    record_id: str
    tenant: str
    boundary: Literal["gateway", "data"]
    boundary_id: str
    operation_id: str
    parent_operation_id: str | None = None  # data reads point at their tool operation
    workflow_id: str | None = None  # root grant ID: joins everything one task did
    verdict: Verdict
    enforced: bool = True  # False in observe mode: verdict recorded, not applied
    reason: str  # stable reason code (CONTRACTS §8), e.g. "out_of_scope"
    detail: str = ""  # human-readable explanation of the reason
    restrictions: dict = {}  # e.g. {"masks": {...}, "rows": ["case:C-184"], "recipient": "agent"}
    grant_id: str | None = None
    grant_chain: list[str] = []
    subject: str | None = None
    deployment_id: str | None = None
    run_id: str | None = None
    mandate_id: str | None = None
    purpose: str | None = None
    purpose_version: int | None = None
    action: str  # "server/tool" for tool calls, "read:<dataset>" for data reads
    resource: str | None = None
    recipient: str | None = None
    request_digest: str | None = None
    policy_version: str | None = None
    policy_ids: list[str] = []
    authority: AuthorityCheckpoint | None = None
    coverage: Coverage = "enforced"
    decided_at: float
    latency_ms: float = 0.0
    policy_origin: PolicyOrigin | None = Field(default=None, exclude_if=lambda value: value is None)
    behavior: BehaviorAnnotation | None = Field(default=None, exclude_if=lambda value: value is None)
    prev_hash: str = GENESIS_HASH
    hash: str = ""


class Outcome(BaseModel):
    """Something that happened to an operation after its decision."""

    outcome_id: str
    tenant: str
    boundary_id: str
    operation_id: str
    status: OutcomeStatus
    at: float
    detail: dict = {}
    receipt: dict | None = None  # the target's receipt, e.g. {"query_id": ..., "row_count": 1}


def record_hash(record: DecisionRecord) -> str:
    """Hash of the record's content (everything except ``hash`` itself), including prev_hash."""
    return digest(record.model_dump(mode="json", exclude={"hash"}))


def _matches_record_hash(record: DecisionRecord) -> bool:
    if record.hash == record_hash(record):
        return True
    # Records sealed before the detail field was added omit it from the hash.
    # Only the empty default can be omitted, so adding text still breaks the seal.
    return record.detail == "" and record.hash == digest(record.model_dump(mode="json", exclude={"hash", "detail"}))


def seal(record: DecisionRecord, prev_hash: str) -> DecisionRecord:
    """Return a copy of ``record`` linked to ``prev_hash`` with its own hash filled in."""
    linked = record.model_copy(update={"prev_hash": prev_hash, "hash": ""})
    return linked.model_copy(update={"hash": record_hash(linked)})


def verify_chain(records: list[DecisionRecord]) -> list[str]:
    """Check a boundary's records (in write order). Returns problems; empty = intact."""
    problems = []
    prev = GENESIS_HASH
    for record in records:
        if record.prev_hash != prev:
            problems.append(f"{record.record_id}: chain broken (prev_hash mismatch)")
        if not _matches_record_hash(record):
            problems.append(f"{record.record_id}: content was modified")
        prev = record.hash
    return problems
