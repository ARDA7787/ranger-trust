"""The change stream boundaries follow: snapshot, catch-up, live SSE, and acknowledgements.

A boundary replica loads ``/v1/snapshot`` (or resumes from its own seq), then
follows ``/v1/stream``. The stream first sends every event after ``since``, then
live events as they commit, plus a heartbeat every ``heartbeat_seconds``.

Lease safety: a replica renews its freshness lease when a heartbeat's
``head_seq`` is <= what it has applied. So a heartbeat must never announce a
head beyond what THIS stream already sent; otherwise a replica could renew its
lease while missing an event (say, a revocation). We therefore send
``head_seq = min(db head, last seq sent)``, measured after draining the backlog.

The SSE generator is a plain sync generator run by Starlette in a worker
thread. It sleeps on the Store's condition, so a commit wakes it at once.
"""

import json
import time
from collections.abc import Iterator

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from warpy.control import db, outbox
from warpy.control.auth import require_boundary
from warpy.control.store import Store, get_store

router = APIRouter()
MAX_CHANGES_LIMIT = 5000


class AckIn(BaseModel):
    seq: int
    policy_versions: dict[str, str] = {}
    lease_until: float | None = None
    clock_offset_ms: float | None = None


@router.get("/v1/snapshot")
def snapshot(store: Store = Depends(get_store), _: str = Depends(require_boundary)) -> dict:
    """Exactly the state after applying events 1..seq."""
    with store.read() as session:
        state = outbox.snapshot(session)
    return {"seq": state.seq, "time": time.time(), "state": state.model_dump(mode="json")}


@router.get("/v1/changes")
def changes(
    since: int = 0, limit: int = 1000, store: Store = Depends(get_store), _: str = Depends(require_boundary)
) -> dict:
    limit = max(1, min(limit, MAX_CHANGES_LIMIT))
    with store.read() as session:
        head = outbox.head_seq(session)  # read first, so no event returned is above head_seq
        found = outbox.events_after(session, since, up_to=head, limit=limit)
    return {"events": [event.model_dump(mode="json") for event in found], "head_seq": head, "time": time.time()}


def _sse(name: str, payload: dict) -> str:
    return f"event: {name}\ndata: {json.dumps(payload)}\n\n"


def stream_events(store: Store, since: int, heartbeat_seconds: float) -> Iterator[str]:
    """Yield SSE text: backlog after ``since``, then live changes and heartbeats, until the store closes."""
    sent = since
    next_heartbeat = time.monotonic()  # first heartbeat right after the backlog
    while not store.closed:
        seen_version = store.version()  # read BEFORE querying, so no commit is missed
        with store.read() as session:
            head = outbox.head_seq(session)
            batch = outbox.events_after(session, sent, up_to=head, limit=500)
        for event in batch:
            yield _sse("change", event.model_dump(mode="json"))
            sent = event.seq
        if batch and sent < head:
            continue  # more backlog to send before any heartbeat
        now = time.monotonic()
        if now >= next_heartbeat:
            yield _sse("heartbeat", {"head_seq": min(head, sent), "time": time.time()})
            next_heartbeat = now + heartbeat_seconds
        store.wait_for_change(seen_version, timeout=max(0.0, next_heartbeat - time.monotonic()))


@router.get("/v1/stream")
def stream(since: int = 0, store: Store = Depends(get_store), _: str = Depends(require_boundary)) -> StreamingResponse:
    return StreamingResponse(
        stream_events(store, since, store.settings.heartbeat_seconds),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/v1/boundaries/{boundary_id}/ack")
def ack(boundary_id: str, body: AckIn, store: Store = Depends(get_store), caller: str = Depends(require_boundary)) -> dict:
    """A boundary reports the last seq it applied (and its policy versions and lease)."""
    if caller != boundary_id:
        raise HTTPException(403, "a boundary may only acknowledge for itself")
    now = time.time()
    with store.write() as session:
        if body.seq > outbox.head_seq(session):
            raise HTTPException(400, "cannot acknowledge a seq that does not exist yet")
        session.add(
            db.BoundaryAck(
                boundary_id=boundary_id,
                seq=body.seq,
                acked_at=now,
                policy_versions=body.policy_versions,
                lease_until=body.lease_until,
                clock_offset_ms=body.clock_offset_ms,
            )
        )
        boundary = session.get(db.Boundary, boundary_id)
        boundary.last_ack_seq, boundary.last_ack_at = body.seq, now
        boundary.policy_versions, boundary.lease_until = body.policy_versions, body.lease_until
        boundary.clock_offset_ms = body.clock_offset_ms
    return {"ok": True, "seq": body.seq, "acked_at": now}
