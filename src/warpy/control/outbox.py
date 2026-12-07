"""The outbox: the ordered change stream every boundary replica follows.

Each authority change appends an event in the SAME transaction as the change
itself (call ``append_event`` inside ``Store.write()``), so an event exists if and
only if its change committed. ``seq`` comes from the integer primary key; the
database write serialization makes seq order equal commit order.

``snapshot`` simply replays every event through ``AuthorityState.apply``. That is
the same code a replica runs, so a snapshot is by construction exactly "events
1..seq applied", with no second implementation that could drift.
"""

import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warpy.control.db import OutboxEvent
from warpy.core.events import Event
from warpy.core.state import AuthorityState


def append_event(session: Session, tenant: str, type: str, data: dict) -> Event:
    """Append one event inside the caller's transaction and return it (with its seq).

    ``data`` must be JSON-ready (use ``model_dump(mode="json")``). ``at`` is taken
    before commit. It is the event's creation time, which bounds the commit from below.
    """
    row = OutboxEvent(tenant=tenant, type=type, at=time.time(), data=data)
    session.add(row)
    session.flush()  # assigns row.seq
    return to_event(row)


def to_event(row: OutboxEvent) -> Event:
    return Event(seq=row.seq, tenant=row.tenant, type=row.type, at=row.at, data=row.data)


def head_seq(session: Session) -> int:
    """The seq of the last committed event (0 if none)."""
    return session.scalar(select(func.max(OutboxEvent.seq))) or 0


def events_after(session: Session, since: int, up_to: int | None = None, limit: int = 1000) -> list[Event]:
    """Events with ``since < seq <= up_to``, oldest first, at most ``limit``."""
    query = select(OutboxEvent).where(OutboxEvent.seq > since)
    if up_to is not None:
        query = query.where(OutboxEvent.seq <= up_to)
    rows = session.scalars(query.order_by(OutboxEvent.seq).limit(limit))
    return [to_event(row) for row in rows]


def snapshot(session: Session) -> AuthorityState:
    """Replay all committed events into a fresh AuthorityState (state.seq = last applied)."""
    state = AuthorityState()
    up_to = head_seq(session)
    since = 0
    while since < up_to:
        batch = events_after(session, since, up_to=up_to, limit=5000)
        if not batch:
            break
        for event in batch:
            state.apply(event)
        since = batch[-1].seq
    return state
