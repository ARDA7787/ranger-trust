"""The evidence store: ingest, hash chains, signed checkpoints and traces.

Two independent chains protect the records:

* Per-boundary chain (written by the boundary): each DecisionRecord carries the
  hash of the previous record at the same boundary. Records may arrive out of
  order (the exporter retries), so to verify we ORDER a boundary's records by
  following ``prev_hash`` from GENESIS_HASH, then run ``core.evidence.verify_chain``.
  Records not reachable from GENESIS reveal a gap or fork.
* Store chain (written here, in ingest order): ``store_hash = digest({prev, record})``.
  An Ed25519-signed checkpoint pins (count, head hash), so deleting or editing
  stored rows later is detectable even by someone holding only the export.

Outcomes are stored idempotently but are not part of either chain (known gap).
"""

import base64
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import select
from sqlalchemy.orm import Session

from warpy.control import db
from warpy.core import ids
from warpy.core.canonical import canonical_json, digest
from warpy.core.evidence import GENESIS_HASH, DecisionRecord, Outcome, verify_chain

# Outcomes that close an allowed operation (anything else leaves its receipt "missing").
FINAL_OUTCOMES = {"confirmed", "failed", "outcome_unknown"}


def store_entry_hash(prev_hash: str, record: dict) -> str:
    return digest({"prev": prev_hash, "record": record})


def ingest_records(session: Session, boundary_id: str, records: list[DecisionRecord]) -> int:
    """Store new records (idempotent by record_id), extending the store chain. Returns how many were new."""
    last = session.scalar(select(db.EvidenceRecord).order_by(db.EvidenceRecord.ingest_seq.desc()).limit(1))
    prev = last.store_hash if last else GENESIS_HASH
    new = 0
    for record in records:
        if record.boundary_id != boundary_id:
            raise ValueError(f"record {record.record_id} belongs to boundary {record.boundary_id}, not {boundary_id}")
        if session.scalar(select(db.EvidenceRecord.ingest_seq).where(db.EvidenceRecord.record_id == record.record_id)):
            continue
        content = record.model_dump(mode="json")
        prev = store_entry_hash(prev, content)
        session.add(
            db.EvidenceRecord(
                record_id=record.record_id,
                tenant=record.tenant,
                boundary_id=record.boundary_id,
                operation_id=record.operation_id,
                parent_operation_id=record.parent_operation_id,
                grant_id=record.grant_id,
                verdict=record.verdict,
                decided_at=record.decided_at,
                record=content,
                store_hash=prev,
                ingested_at=time.time(),
            )
        )
        session.flush()
        new += 1
    return new


def ingest_outcomes(session: Session, boundary_id: str, outcomes: list[Outcome]) -> int:
    """Store new outcomes (idempotent by outcome_id). Returns how many were new."""
    new = 0
    for outcome in outcomes:
        if outcome.boundary_id != boundary_id:
            raise ValueError(f"outcome {outcome.outcome_id} belongs to boundary {outcome.boundary_id}, not {boundary_id}")
        if session.get(db.EvidenceOutcome, outcome.outcome_id) is not None:
            continue
        session.add(
            db.EvidenceOutcome(
                outcome_id=outcome.outcome_id,
                tenant=outcome.tenant,
                boundary_id=outcome.boundary_id,
                operation_id=outcome.operation_id,
                status=outcome.status,
                at=outcome.at,
                outcome=outcome.model_dump(mode="json"),
                ingested_at=time.time(),
            )
        )
        session.flush()
        new += 1
    return new


def trace(session: Session, operation_id: str) -> dict | None:
    """Decisions, outcomes and linked data reads of one operation, plus what is missing.

    Returns None if nothing at all is known about the operation.
    """
    decisions = [
        row.record
        for row in session.scalars(
            select(db.EvidenceRecord).where(db.EvidenceRecord.operation_id == operation_id).order_by(db.EvidenceRecord.decided_at)
        )
    ]
    outcomes = [
        row.outcome
        for row in session.scalars(
            select(db.EvidenceOutcome).where(db.EvidenceOutcome.operation_id == operation_id).order_by(db.EvidenceOutcome.at)
        )
    ]
    read_ids = sorted(
        set(session.scalars(select(db.EvidenceRecord.operation_id).where(db.EvidenceRecord.parent_operation_id == operation_id)))
    )
    if not decisions and not outcomes and not read_ids:
        return None
    reads = [trace(session, read_id) for read_id in read_ids]
    missing = []
    # An operation needs a receipt if it was allowed, or recorded-but-not-enforced (observe mode dispatches anyway).
    needs_receipt = any(d["verdict"] == "allow" or not d.get("enforced", True) for d in decisions)
    statuses = {o["status"] for o in outcomes}
    if needs_receipt and not statuses & FINAL_OUTCOMES:
        how = "dispatched, never confirmed" if "dispatched" in statuses else "allowed, no outcome reported"
        missing.append(f"no receipt for {operation_id} ({how})")
    for read in reads:
        missing.extend(read["missing"])
    return {"operation_id": operation_id, "decisions": decisions, "outcomes": outcomes, "reads": reads, "missing": missing}


# --- chains and checkpoints ----------------------------------------------------


def boundary_chain_problems(session: Session, boundary_id: str) -> list[str]:
    """Verify one boundary's chain, ordering records by following prev_hash from GENESIS."""
    rows = session.scalars(
        select(db.EvidenceRecord).where(db.EvidenceRecord.boundary_id == boundary_id).order_by(db.EvidenceRecord.ingest_seq)
    )
    records = [DecisionRecord.model_validate(row.record) for row in rows]
    by_prev: dict[str, list[DecisionRecord]] = {}
    for record in records:
        by_prev.setdefault(record.prev_hash, []).append(record)
    problems = [
        f"{boundary_id}: fork, {len(found)} records follow {prev}" for prev, found in by_prev.items() if len(found) > 1
    ]
    ordered, linked, current = [], set(), GENESIS_HASH
    while current in by_prev and by_prev[current][0].record_id not in linked:
        record = by_prev[current][0]
        ordered.append(record)
        linked.add(record.record_id)
        current = record.hash
    problems.extend(f"{boundary_id}: {problem}" for problem in verify_chain(ordered))
    unlinked = [record.record_id for record in records if record.record_id not in linked]
    if unlinked:
        problems.append(f"{boundary_id}: {len(unlinked)} record(s) not linked to the chain (gap or edit), e.g. {unlinked[0]}")
    return problems


def store_chain(session: Session) -> tuple[list[str], list[str]]:
    """Recompute the store chain. Returns (problems, stored hash at each position)."""
    problems, hashes, prev = [], [], GENESIS_HASH
    for row in session.scalars(select(db.EvidenceRecord).order_by(db.EvidenceRecord.ingest_seq)):
        if row.store_hash != store_entry_hash(prev, row.record):
            problems.append(f"store chain broken at record {row.record_id} (deleted or edited evidence)")
        hashes.append(row.store_hash)
        prev = row.store_hash
    return problems, hashes


def public_key_pem(private_key_pem: str) -> str:
    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def checkpoint_message(checkpoint_id: str, count: int, head_hash: str, signed_at: float) -> bytes:
    """The exact bytes a checkpoint signature covers (RFC 8785 canonical JSON)."""
    return canonical_json({"checkpoint_id": checkpoint_id, "count": count, "head_hash": head_hash, "signed_at": signed_at})


def make_checkpoint(session: Session, private_key_pem: str) -> db.EvidenceCheckpoint:
    """Sign the current store chain head with Ed25519 and save the checkpoint."""
    problems, hashes = store_chain(session)
    if problems:
        raise ValueError("refusing to sign a broken store chain: " + "; ".join(problems[:3]))
    checkpoint_id, signed_at = ids.new_id(ids.CHECKPOINT), time.time()
    head_hash = hashes[-1] if hashes else GENESIS_HASH
    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    signature = key.sign(checkpoint_message(checkpoint_id, len(hashes), head_hash, signed_at))
    checkpoint = db.EvidenceCheckpoint(
        checkpoint_id=checkpoint_id,
        count=len(hashes),
        head_hash=head_hash,
        signed_at=signed_at,
        signature=base64.b64encode(signature).decode(),
        public_key=public_key_pem(private_key_pem),
    )
    session.add(checkpoint)
    return checkpoint


def checkpoint_valid(checkpoint: dict) -> bool:
    """True if the checkpoint's Ed25519 signature verifies with its public key."""
    try:
        key = serialization.load_pem_public_key(checkpoint["public_key"].encode())
        if not isinstance(key, ed25519.Ed25519PublicKey):
            return False
        message = checkpoint_message(
            checkpoint["checkpoint_id"], checkpoint["count"], checkpoint["head_hash"], checkpoint["signed_at"]
        )
        key.verify(base64.b64decode(checkpoint["signature"]), message)
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False


def checkpoint_dict(row: db.EvidenceCheckpoint) -> dict:
    return {
        "checkpoint_id": row.checkpoint_id,
        "count": row.count,
        "head_hash": row.head_hash,
        "signed_at": row.signed_at,
        "signature": row.signature,
        "public_key": row.public_key,
    }


def verify(session: Session, tenant: str | None) -> list[str]:
    """All problems: per-boundary chains (of boundaries the tenant used), store chain, checkpoints."""
    query = select(db.EvidenceRecord.boundary_id).distinct()
    if tenant is not None:
        query = query.where(db.EvidenceRecord.tenant == tenant)
    problems = []
    for boundary_id in sorted(session.scalars(query)):
        problems.extend(boundary_chain_problems(session, boundary_id))
    store_problems, hashes = store_chain(session)
    problems.extend(store_problems)
    for row in session.scalars(select(db.EvidenceCheckpoint).order_by(db.EvidenceCheckpoint.signed_at)):
        if not checkpoint_valid(checkpoint_dict(row)):
            problems.append(f"checkpoint {row.checkpoint_id}: bad signature")
        expected = GENESIS_HASH if row.count == 0 else (hashes[row.count - 1] if row.count <= len(hashes) else None)
        if expected != row.head_hash:
            problems.append(f"checkpoint {row.checkpoint_id}: store no longer matches (records deleted or edited)")
    return problems
