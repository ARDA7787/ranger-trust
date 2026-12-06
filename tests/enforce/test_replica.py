"""Replica: applies events, follows the stream, renews and loses its lease, resumes, ignores old snapshots."""

import time

from fastapi.testclient import TestClient

from warpy.core import events
from warpy.core.events import Heartbeat
from warpy.core.tokens import generate_private_key_pem
from warpy.enforce.replica import Replica, _parse_sse

from tests.enforce.fake_control import FakeControl, ServerThread, wait_for
from tests.enforce.fixtures import seed

BOUNDARY = "gateway-1"


def make_control() -> tuple[FakeControl, str]:
    control = FakeControl(heartbeat_seconds=0.05)
    key = generate_private_key_pem()
    control.register_boundary(BOUNDARY, key)
    seed(control)
    return control, key


def test_never_fresh_before_first_sync():
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()))
    assert replica.is_fresh() is False
    assert replica.checkpoint().fresh is False


def test_sync_once_applies_events_and_renews_lease():
    control, key = make_control()
    revoked: list[list[str]] = []
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()), on_revoked=revoked.append)
    replica.sync_once()
    assert replica.state.seq == control.head_seq
    assert replica.is_fresh()
    assert replica.policy_versions() == {"acme": "v1"}

    control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya", "g-spec"], "revocation_id": "rvk_1", "reason": "test"})
    assert replica.sync_once() == 1
    assert replica.state.grants["g-maya"].status == "revoked"
    assert revoked == [["g-maya", "g-spec"]]


def test_send_ack_reports_seq_versions_and_lease():
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()))
    replica.sync_once()
    replica.send_ack()
    ack = control.acks[-1]
    assert ack["boundary_id"] == BOUNDARY
    assert ack["seq"] == control.head_seq
    assert ack["policy_versions"] == {"acme": "v1"}
    assert ack["lease_until"] == replica.lease_until
    assert "clock_offset_ms" in ack


def test_ensure_known_catches_up_on_a_just_issued_grant_but_never_refreshes_a_stale_replica():
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()))
    replica.ensure_known("g-maya")  # never synced = stale: the shortcut must not sync
    assert replica.state.seq == 0 and not replica.is_fresh()

    replica.sync_once()
    new_grant = replica.state.grants["g-maya"].model_copy(update={"grant_id": "g-new"}).model_dump(mode="json")
    control.add(events.GRANT_ISSUED, new_grant)
    assert "g-new" not in replica.state.grants
    replica.ensure_known("g-new")
    assert "g-new" in replica.state.grants


def test_older_snapshot_is_ignored():
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()))
    replica.sync_once()
    control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya"], "revocation_id": "rvk_1", "reason": "test"})
    replica.sync_once()
    applied = replica.state.seq

    control.snapshot_seq = 3  # a lagging control serves an old snapshot (before the revocation)
    assert replica.load_snapshot() is False
    assert replica.state.seq == applied
    assert replica.state.grants["g-maya"].status == "revoked"


def test_heartbeat_ahead_of_applied_seq_does_not_renew():
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, lease_seconds=0.3, client=TestClient(control.app()))
    replica.sync_once()
    time.sleep(0.35)
    assert not replica.is_fresh()
    replica.on_heartbeat(Heartbeat(head_seq=replica.state.seq + 1, time=time.time()))
    assert not replica.is_fresh()
    replica.on_heartbeat(Heartbeat(head_seq=replica.state.seq, time=time.time()))
    assert replica.is_fresh()


def test_delayed_heartbeat_cannot_restart_expired_lease():
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()))
    replica.sync_once()
    current_deadline = replica.lease_until
    replica.on_heartbeat(Heartbeat(head_seq=replica.state.seq, time=time.time() - 20))
    assert replica.lease_until == current_deadline


def test_lease_expiry_uses_monotonic_time(monkeypatch):
    control, key = make_control()
    replica = Replica("http://testserver", BOUNDARY, key, client=TestClient(control.app()))
    replica.sync_once()
    deadline = replica._lease_deadline
    monkeypatch.setattr(time, "time", lambda: 100.0)
    monkeypatch.setattr(time, "monotonic", lambda: deadline + 1)
    assert not replica.is_fresh()


def test_stream_applies_events_renews_lease_and_goes_stale_when_stream_stops():
    control, key = make_control()
    with ServerThread(control.app()) as server:
        replica = Replica(server.url, BOUNDARY, key, lease_seconds=0.5, ack_interval=0.2)
        replica.start()
        try:
            assert wait_for(replica.is_fresh)
            assert replica.state.seq == control.head_seq

            control.add(events.GRANT_REVOKED, {"grant_ids": ["g-dev"], "revocation_id": "rvk_2", "reason": "test"})
            assert wait_for(lambda: replica.state.grants["g-dev"].status == "revoked")
            # The ack thread reports the new seq promptly.
            assert wait_for(lambda: any(a["seq"] == control.head_seq for a in control.acks))

            # Partition: the stream stays open but sends nothing; the lease runs out.
            control.paused = True
            assert wait_for(lambda: not replica.is_fresh(), timeout=2.0)
            control.paused = False
            assert wait_for(replica.is_fresh, timeout=3.0)
        finally:
            replica.stop()
            control.close()


def test_reconnect_resumes_from_applied_seq():
    control, key = make_control()
    with ServerThread(control.app()) as server:
        replica = Replica(server.url, BOUNDARY, key, lease_seconds=2.0)
        replica.start()
        try:
            assert wait_for(replica.is_fresh)
            applied = replica.state.seq
            control.drop_streams()
            control.add(events.GRANT_REVOKED, {"grant_ids": ["g-ed"], "revocation_id": "rvk_3", "reason": "test"})
            assert wait_for(lambda: replica.state.grants["g-ed"].status == "revoked", timeout=5.0)
            assert control.stream_since[0] == applied  # first connection: after the snapshot
            assert len(control.stream_since) >= 2
            assert control.stream_since[1] >= applied  # reconnect resumes, never restarts from 0
        finally:
            replica.stop()
            control.close()


def test_replica_with_unreachable_control_stays_stale():
    key = generate_private_key_pem()
    replica = Replica("http://127.0.0.1:9", BOUNDARY, key, lease_seconds=0.5)
    replica.start()
    try:
        time.sleep(0.3)
        assert not replica.is_fresh()
    finally:
        replica.stop()


def test_parse_sse_handles_multiline_data_and_comments():
    lines = [": hello", "event: change", "data: {\"a\":", "data: 1}", "", "event: heartbeat", "data: {}", ""]
    assert list(_parse_sse(iter(lines))) == [("change", "{\"a\":\n1}"), ("heartbeat", "{}")]
