"""The boundary's local, durable, hash-chained evidence log, and its exporter.

Every verdict (allow AND deny) is written here BEFORE the boundary acts on it
(CONTRACTS §5 step 11, §6 step 9). If the write fails, the caller must not
dispatch: ``write`` raises ``EvidenceWriteError`` and the boundary answers
``evidence_unavailable``.

Why plain ``sqlite3`` and not SQLAlchemy: this is one small append-only file per
boundary where the exact durability settings matter, and the stdlib makes them
explicit: ``journal_mode=WAL`` (writers do not block the exporter's reads) and
``synchronous=FULL`` (a committed record survives a power cut). ``write`` returns
only after COMMIT.

Records are sealed into a local hash chain (``warpy.core.evidence.seal``), so a
deleted or edited record is detectable. A background exporter ships records and
outcomes to warpy-control in batches; control's ingest is idempotent by ID, so a
retry after a lost response is harmless. If control is down, records simply wait
here: the hot path never waits for the exporter.
"""

import json
import logging
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path

import httpx

from warpy.core.evidence import GENESIS_HASH, DecisionRecord, Outcome, seal

log = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    position     INTEGER PRIMARY KEY AUTOINCREMENT,  -- write order = chain order
    record_id    TEXT NOT NULL UNIQUE,
    operation_id TEXT NOT NULL,
    grant_id     TEXT,
    hash         TEXT NOT NULL,
    body         TEXT NOT NULL,                      -- the sealed DecisionRecord as JSON
    exported     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS records_operation ON records (operation_id);
CREATE INDEX IF NOT EXISTS records_grant ON records (grant_id);
CREATE INDEX IF NOT EXISTS records_exported ON records (exported, position);
CREATE TABLE IF NOT EXISTS outcomes (
    position     INTEGER PRIMARY KEY AUTOINCREMENT,
    outcome_id   TEXT NOT NULL UNIQUE,
    operation_id TEXT NOT NULL,
    body         TEXT NOT NULL,
    exported     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outcomes_operation ON outcomes (operation_id);
CREATE INDEX IF NOT EXISTS outcomes_exported ON outcomes (exported, position);
"""


class EvidenceWriteError(Exception):
    """The evidence could not be written durably. The operation must not proceed."""


class EvidenceLog:
    """Append-only decision records and outcomes for one boundary, in one SQLite file."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # One connection shared by all threads, serialized by our own lock.
        # isolation_level=None = autocommit: each INSERT is its own committed transaction.
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(_SCHEMA)
        self._lock = threading.Lock()
        row = self._db.execute("SELECT hash FROM records ORDER BY position DESC LIMIT 1").fetchone()
        self._head_hash = row[0] if row else GENESIS_HASH
        self._exporter: threading.Thread | None = None
        self._stop = threading.Event()

    # ----- writing -------------------------------------------------------------

    def write(self, record: DecisionRecord) -> DecisionRecord:
        """Seal ``record`` onto the chain and commit it. Returns the sealed record.

        Raises EvidenceWriteError if anything goes wrong; the caller must then deny.
        """
        with self._lock:
            sealed = seal(record, self._head_hash)
            try:
                self._db.execute(
                    "INSERT INTO records (record_id, operation_id, grant_id, hash, body) VALUES (?, ?, ?, ?, ?)",
                    (sealed.record_id, sealed.operation_id, sealed.grant_id, sealed.hash, sealed.model_dump_json()),
                )
            except sqlite3.Error as exc:
                raise EvidenceWriteError(f"could not write decision record {record.record_id}: {exc}") from exc
            self._head_hash = sealed.hash
            return sealed

    def add_outcome(self, outcome: Outcome) -> None:
        """Record what happened to an operation. Raises EvidenceWriteError on failure."""
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO outcomes (outcome_id, operation_id, body) VALUES (?, ?, ?)",
                    (outcome.outcome_id, outcome.operation_id, outcome.model_dump_json()),
                )
            except sqlite3.Error as exc:
                raise EvidenceWriteError(f"could not write outcome {outcome.outcome_id}: {exc}") from exc

    def close(self) -> None:
        """Stop the exporter and close the file. Later writes raise EvidenceWriteError."""
        self.stop_exporter()
        with self._lock:
            self._db.close()

    # ----- reading -------------------------------------------------------------

    def records(self) -> list[DecisionRecord]:
        """Every record, in chain order."""
        return self._records("SELECT body FROM records ORDER BY position")

    def records_for_operation(self, operation_id: str) -> list[DecisionRecord]:
        return self._records("SELECT body FROM records WHERE operation_id = ? ORDER BY position", (operation_id,))

    def outcomes_for_operation(self, operation_id: str) -> list[Outcome]:
        with self._lock:
            rows = self._db.execute(
                "SELECT body FROM outcomes WHERE operation_id = ? ORDER BY position", (operation_id,)
            ).fetchall()
        return [Outcome.model_validate_json(row[0]) for row in rows]

    def count_by_grant(self, grant_id: str, verdict: str | None = None) -> int:
        """How many decisions were made under ``grant_id`` (optionally only allows or denies)."""
        records = self._records("SELECT body FROM records WHERE grant_id = ?", (grant_id,))
        return sum(1 for r in records if verdict is None or r.verdict == verdict)

    def pending_export(self) -> tuple[int, int]:
        """(records, outcomes) not yet accepted by control."""
        with self._lock:
            records = self._db.execute("SELECT COUNT(*) FROM records WHERE exported = 0").fetchone()[0]
            outcomes = self._db.execute("SELECT COUNT(*) FROM outcomes WHERE exported = 0").fetchone()[0]
        return records, outcomes

    def _records(self, sql: str, params: tuple = ()) -> list[DecisionRecord]:
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        return [DecisionRecord.model_validate_json(row[0]) for row in rows]

    # ----- exporting -----------------------------------------------------------

    def export_once(self, control_url: str, auth: Callable[[], str], client: httpx.Client, batch_size: int = 200) -> int:
        """Ship one batch of records, then one of outcomes. Returns how many were accepted.

        Records go first so control sees a decision before its outcomes. Raises
        if control does not accept them; nothing is marked exported then.
        """
        shipped = 0
        for table, key, field in [("records", "record_id", "records"), ("outcomes", "outcome_id", "outcomes")]:
            with self._lock:
                rows = self._db.execute(
                    f"SELECT position, body FROM {table} WHERE exported = 0 ORDER BY position LIMIT ?", (batch_size,)
                ).fetchall()
            if not rows:
                continue
            bodies = [json.loads(row[1]) for row in rows]
            response = client.post(
                f"{control_url.rstrip('/')}/v1/evidence/{field}",
                json={field: bodies},
                headers={"Authorization": f"Bearer {auth()}"},
            )
            response.raise_for_status()
            with self._lock:
                self._db.executemany(f"UPDATE {table} SET exported = 1 WHERE position = ?", [(row[0],) for row in rows])
            shipped += len(rows)
        return shipped

    def start_exporter(
        self,
        control_url: str,
        auth: Callable[[], str],
        interval: float = 1.0,
        client: httpx.Client | None = None,
    ) -> None:
        """Ship unexported evidence to control in the background, forever, with retries.

        ``auth()`` returns a fresh bearer token (a BoundaryAssertion) for each call.
        """
        http = client or httpx.Client(timeout=10.0)
        self._stop.clear()

        def loop() -> None:
            backoff = interval
            while not self._stop.is_set():
                try:
                    shipped = self.export_once(control_url, auth, http)
                    backoff = interval
                    if shipped:
                        continue  # more may be waiting: keep draining
                except Exception as exc:  # anything at all: keep the records and retry later
                    log.warning("evidence export failed, retrying in %.1fs: %s", backoff, exc)
                    backoff = min(backoff * 2, 30.0)
                self._stop.wait(backoff)

        self._exporter = threading.Thread(target=loop, name="evidence-exporter", daemon=True)
        self._exporter.start()

    def stop_exporter(self) -> None:
        self._stop.set()
        if self._exporter is not None:
            self._exporter.join(timeout=5.0)
            self._exporter = None
