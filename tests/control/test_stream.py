"""Snapshot, changes and the SSE stream (a real uvicorn server, since SSE never ends)."""

import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn

from tests.control.helpers import Harness
from warpy.core.events import Event
from warpy.core.state import AuthorityState


def test_snapshot_equals_replay_of_changes(control):
    root = control.task_grant()
    control.child_grant(root["access_token"])
    control.post(f"/v1/grants/{root['grant_id']}/revoke", {"reason": "x"})
    control.mandate_grant()

    snap = control.client.get("/v1/snapshot", headers=control.boundary_headers()).json()
    replayed = AuthorityState()
    for event in control.events():
        replayed.apply(Event.model_validate(event))
    assert snap["seq"] == replayed.seq > 0
    assert AuthorityState.model_validate(snap["state"]) == replayed
    assert replayed.grants[root["grant_id"]].status == "revoked"
    assert replayed.bundles["acme"].version == "v1"


def test_changes_paging_and_head(control):
    head = control.client.get("/healthz").json()["head_seq"]
    response = control.client.get("/v1/changes", params={"since": 2, "limit": 3}, headers=control.boundary_headers())
    body = response.json()
    assert [e["seq"] for e in body["events"]] == [3, 4, 5]
    assert body["head_seq"] == head


def test_stream_endpoints_need_a_fresh_boundary_assertion(control):
    assert control.client.get("/v1/snapshot").status_code == 401
    assert control.client.get("/v1/snapshot", headers=control.headers("viewer")).status_code == 401
    token = control.boundary_assertion("gateway-1", jti="jti_fixed")
    headers = {"Authorization": f"Bearer {token}"}
    assert control.client.get("/v1/changes", headers=headers).status_code == 200
    replay = control.client.get("/v1/changes", headers=headers)
    assert replay.status_code == 401 and "replay" in replay.json()["detail"]


def test_unknown_boundary_is_rejected(control):
    token = control.boundary_assertion("gateway-unknown")
    assert control.client.get("/v1/snapshot", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_ack_beyond_head_is_rejected(control):
    response = control.client.post(
        "/v1/boundaries/gateway-1/ack", json={"seq": 10_000}, headers=control.boundary_headers()
    )
    assert response.status_code == 400


# --- SSE over a real server ----------------------------------------------------------


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def served(tmp_path):
    harness = Harness(tmp_path, heartbeat_seconds=0.2).seed()
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(harness.app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    yield harness, f"http://127.0.0.1:{port}"
    harness.app.state.store.close()  # wakes the SSE generator so the server can stop
    server.should_exit = True
    thread.join(timeout=10)


def read_sse(lines, want) -> list[tuple[str, dict]]:
    """Read SSE messages until ``want(messages)`` is true."""
    messages, name = [], None
    for line in lines:
        if line.startswith("event: "):
            name = line[len("event: ") :]
        elif line.startswith("data: "):
            messages.append((name, json.loads(line[len("data: ") :])))
            if want(messages):
                return messages
    raise AssertionError("stream ended early")


def test_sse_sends_backlog_heartbeats_and_live_changes(served):
    harness, url = served
    head = harness.client.get("/healthz").json()["head_seq"]
    headers = harness.boundary_headers()
    with httpx.stream("GET", f"{url}/v1/stream", params={"since": head - 2}, headers=headers, timeout=10) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        lines = response.iter_lines()
        first = read_sse(lines, lambda m: m[-1][0] == "heartbeat")
        assert [m[1]["seq"] for m in first if m[0] == "change"] == [head - 1, head]
        assert first[-1][1]["head_seq"] == head

        # A live change arrives promptly, and later heartbeats never claim more than was sent.
        grant = harness.task_grant()
        live = read_sse(lines, lambda m: any(x[0] == "change" and x[1]["type"] == "grant.issued" for x in m))
        sent = max(m[1]["seq"] for m in live if m[0] == "change")
        assert any(m[1]["data"].get("grant_id") == grant["grant_id"] for m in live if m[0] == "change")
        beat = read_sse(lines, lambda m: m[-1][0] == "heartbeat")[-1][1]
        assert beat["head_seq"] == sent


def test_sse_heartbeat_never_exceeds_what_was_sent(served):
    harness, url = served
    with httpx.stream("GET", f"{url}/v1/stream", params={"since": 0}, headers=harness.boundary_headers(), timeout=10) as r:
        sent, beats = 0, 0
        lines = r.iter_lines()
        name = None
        for line in lines:
            if line.startswith("event: "):
                name = line[7:]
            elif line.startswith("data: "):
                data = json.loads(line[6:])
                if name == "change":
                    sent = data["seq"]
                else:
                    assert data["head_seq"] <= sent
                    beats += 1
                    if beats == 2:
                        break
