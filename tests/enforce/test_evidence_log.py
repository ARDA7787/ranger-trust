"""EvidenceLog: durable chained writes, queries, failure, and the exporter."""

import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from warpy.core.evidence import Outcome, verify_chain, DecisionRecord
from warpy.core.tokens import generate_private_key_pem
from warpy.enforce.auth import boundary_assertion
from warpy.enforce.evidence_log import EvidenceLog, EvidenceWriteError

from tests.enforce.fake_control import FakeControl, wait_for


def record(n: int, grant_id: str = "g-1", verdict: str = "allow") -> DecisionRecord:
    return DecisionRecord(
        record_id=f"rec_{n}",
        tenant="acme",
        boundary="gateway",
        boundary_id="gateway-1",
        operation_id=f"op_{n}",
        verdict=verdict,
        reason="allowed" if verdict == "allow" else "out_of_scope",
        grant_id=grant_id,
        action="claims/get_claim",
        decided_at=time.time(),
    )


def outcome(n: int, status: str = "dispatched") -> Outcome:
    return Outcome(outcome_id=f"out_{n}_{status}", tenant="acme", boundary_id="gateway-1", operation_id=f"op_{n}", status=status, at=time.time())


def test_wal_and_full_sync(tmp_path):
    log = EvidenceLog(tmp_path / "log.db")
    assert log._db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert log._db.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL


def test_writes_are_chained_and_survive_reopen(tmp_path):
    path = tmp_path / "log.db"
    log = EvidenceLog(path)
    first = log.write(record(1))
    second = log.write(record(2, verdict="deny"))
    assert second.prev_hash == first.hash
    log.close()

    reopened = EvidenceLog(path)
    third = reopened.write(record(3))
    assert third.prev_hash == second.hash
    assert verify_chain(reopened.records()) == []
    assert reopened.count_by_grant("g-1") == 3
    assert reopened.count_by_grant("g-1", verdict="deny") == 1
    assert [r.record_id for r in reopened.records_for_operation("op_2")] == ["rec_2"]


def test_tampering_is_detected(tmp_path):
    log = EvidenceLog(tmp_path / "log.db")
    log.write(record(1))
    log.write(record(2))
    raw = sqlite3.connect(tmp_path / "log.db")
    body = raw.execute("SELECT body FROM records WHERE record_id = 'rec_1'").fetchone()[0]
    raw.execute("UPDATE records SET body = ? WHERE record_id = 'rec_1'", (body.replace('"allow"', '"deny"'),))
    raw.commit()
    assert verify_chain(log.records()) != []


def test_write_failure_raises(tmp_path):
    log = EvidenceLog(tmp_path / "log.db")
    log.close()
    with pytest.raises(EvidenceWriteError):
        log.write(record(1))
    with pytest.raises(EvidenceWriteError):
        log.add_outcome(outcome(1))


def test_duplicate_record_id_is_rejected(tmp_path):
    log = EvidenceLog(tmp_path / "log.db")
    log.write(record(1))
    with pytest.raises(EvidenceWriteError):
        log.write(record(1))
    assert verify_chain(log.records()) == []  # the failed write did not move the chain head


def test_exporter_ships_records_and_outcomes_and_retries(tmp_path):
    control = FakeControl()
    key = generate_private_key_pem()
    control.register_boundary("gateway-1", key)
    log = EvidenceLog(tmp_path / "log.db")
    log.write(record(1))
    log.add_outcome(outcome(1))
    client = TestClient(control.app())

    control.fail_evidence = True
    log.start_exporter("http://testserver", lambda: boundary_assertion("gateway-1", key), interval=0.05, client=client)
    try:
        time.sleep(0.2)
        assert log.pending_export() == (1, 1)  # control down: nothing marked exported
        control.fail_evidence = False
        assert wait_for(lambda: log.pending_export() == (0, 0))
        assert set(control.records) == {"rec_1"}
        assert set(control.outcomes) == {"out_1_dispatched"}
        log.write(record(2))
        assert wait_for(lambda: "rec_2" in control.records)
    finally:
        log.stop_exporter()


def test_failed_append_with_two_competing_writers_preserves_chain_head(tmp_path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    path = tmp_path / "boundary.db"
    log = EvidenceLog(path)
    first = log.write(record(1))
    start = Barrier(2)

    def append(number: int) -> DecisionRecord | None:
        start.wait(timeout=5)
        try:
            return log.write(record(number))
        except EvidenceWriteError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        duplicate, successful = list(pool.map(append, (1, 2)))
    assert duplicate is None
    assert successful is not None and successful.prev_hash == first.hash
    log.add_outcome(outcome(2))
    log.close()

    with sqlite3.connect(path) as database:
        assert database.execute("SELECT COUNT(*) FROM records").fetchone() == (2,)
    reopened = EvidenceLog(path)
    try:
        assert reopened.outcomes_for_operation("op_1") == []
        assert [event.status for event in reopened.outcomes_for_operation("op_2")] == ["dispatched"]
        assert reopened.write(record(3)).prev_hash == successful.hash
        assert verify_chain(reopened.records()) == []
    finally:
        reopened.close()
