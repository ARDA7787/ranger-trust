"""Database access for warpy-control: read sessions, write transactions and change notification.

Why a process-wide write lock: the outbox ``seq`` is assigned when a row is
inserted, but readers see it only after commit. If two transactions interleave,
seq 8 can commit before seq 7, and a stream reader that already sent 8 would
skip 7 forever (a known outbox pitfall). Holding ONE lock around every write
transaction makes seq order equal commit order. It also keeps SQLite from
returning "database is locked" under concurrent writers.

After every write commits, ``Store`` bumps a counter and wakes the stream readers
waiting on its Condition, so SSE clients see changes immediately.
"""

import threading
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import Request
from sqlalchemy.orm import Session, sessionmaker

from warpy.control.db import make_engine
from warpy.control.settings import ControlSettings

# ONE lock for the whole process: every write transaction runs while holding it.
WRITE_LOCK = threading.Lock()


class Store:
    """Owns the engine, hands out sessions, and wakes stream readers after commits."""

    def __init__(self, settings: ControlSettings) -> None:
        self.settings = settings
        self.engine = make_engine(settings.database_url)
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)
        self._changed = threading.Condition()
        self._version = 0  # bumped after every committed write
        self.closed = False

    @contextmanager
    def read(self) -> Iterator[Session]:
        """A session for reads only. Nothing it does is committed."""
        with self._sessions() as session:
            yield session

    @contextmanager
    def write(self) -> Iterator[Session]:
        """One write transaction: commit on success, roll back on any exception.

        Runs under WRITE_LOCK, so outbox seq order equals commit order.
        """
        with WRITE_LOCK:
            with self._sessions() as session:
                with session.begin():
                    yield session
        self._notify()

    def version(self) -> int:
        """A counter that changes after every committed write (for wait_for_change)."""
        with self._changed:
            return self._version

    def wait_for_change(self, seen_version: int, timeout: float) -> None:
        """Block until a write commits after ``seen_version`` was read, or ``timeout`` passes."""
        with self._changed:
            self._changed.wait_for(lambda: self._version != seen_version or self.closed, timeout=timeout)

    def close(self) -> None:
        """Wake every waiting stream so it can end, then release the engine."""
        with self._changed:
            self.closed = True
            self._changed.notify_all()
        self.engine.dispose()

    def _notify(self) -> None:
        with self._changed:
            self._version += 1
            self._changed.notify_all()


def get_store(request: Request) -> Store:
    """FastAPI dependency: the app's Store."""
    return request.app.state.store
