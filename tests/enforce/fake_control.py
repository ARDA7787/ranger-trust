"""A tiny in-memory stand-in for warpy-control, for enforce tests.

It serves exactly the endpoints a boundary uses (CONTRACTS §4): JWKS, snapshot,
changes, the SSE stream, acks, evidence ingest and sightings. Every boundary
call must carry a valid BoundaryAssertion, so the tests also exercise auth.py.

Knobs for failure tests:
    paused            the stream sends nothing (simulates a partition)
    snapshot_seq      serve a snapshot at this (older) seq instead of the head
    drop_streams()    end every open stream (simulates a control restart)
"""

import json
import socket
import threading
import time

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import StreamingResponse

from warpy.core.claims import CONTROL_AUDIENCE
from warpy.core.events import Event
from warpy.core.state import AuthorityState
from warpy.core.tokens import TYP_BOUNDARY, TokenError, generate_private_key_pem, make_jwks, public_jwk, verify_jwt

ISSUER_KID = "warpy-control-1"


class FakeControl:
    def __init__(self, heartbeat_seconds: float = 0.1) -> None:
        self.heartbeat_seconds = heartbeat_seconds
        self.issuer_key = generate_private_key_pem()
        self.boundary_jwks: list[dict] = []
        self.events: list[Event] = []
        self.acks: list[dict] = []
        self.records: dict[str, dict] = {}
        self.outcomes: dict[str, dict] = {}
        self.sightings: list[dict] = []
        self.stream_since: list[int] = []  # the ``since`` of every stream connection
        self.paused = False
        self.snapshot_seq: int | None = None
        self.fail_evidence = False
        self._generation = 0  # bumped by drop_streams()
        self._closed = False
        self._lock = threading.Lock()

    # ----- test helpers --------------------------------------------------------

    def register_boundary(self, boundary_id: str, key_pem: str) -> None:
        self.boundary_jwks.append(public_jwk(key_pem, boundary_id))

    def add(self, type_: str, data: dict, tenant: str = "acme") -> Event:
        with self._lock:
            event = Event(seq=len(self.events) + 1, tenant=tenant, type=type_, at=time.time(), data=data)
            self.events.append(event)
            return event

    @property
    def head_seq(self) -> int:
        return len(self.events)

    def state_at(self, seq: int) -> AuthorityState:
        state = AuthorityState()
        for event in self.events[:seq]:
            state.apply(event)
        return state

    def drop_streams(self) -> None:
        self._generation += 1

    def close(self) -> None:
        self._closed = True

    # ----- the app -------------------------------------------------------------

    def _check_boundary(self, authorization: str | None) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing boundary assertion")
        try:
            claims = verify_jwt(
                authorization[len("Bearer ") :], make_jwks(*self.boundary_jwks), typ=TYP_BOUNDARY, audience=CONTROL_AUDIENCE
            )
        except TokenError as exc:
            raise HTTPException(401, str(exc)) from exc
        return claims["sub"]

    def app(self) -> FastAPI:
        app = FastAPI()

        @app.get("/.well-known/jwks.json")
        def issuer_jwks() -> dict:
            return make_jwks(public_jwk(self.issuer_key, ISSUER_KID))

        @app.get("/v1/boundaries/jwks")
        def boundaries_jwks() -> dict:
            return make_jwks(*self.boundary_jwks)

        @app.get("/v1/snapshot")
        def snapshot(authorization: str | None = Header(None)) -> dict:
            self._check_boundary(authorization)
            seq = self.head_seq if self.snapshot_seq is None else self.snapshot_seq
            return {"seq": seq, "time": time.time(), "state": self.state_at(seq).model_dump(mode="json")}

        @app.get("/v1/changes")
        def changes(since: int = 0, limit: int = 1000, authorization: str | None = Header(None)) -> dict:
            self._check_boundary(authorization)
            batch = [e.model_dump(mode="json") for e in self.events if e.seq > since][:limit]
            return {"events": batch, "head_seq": self.head_seq, "time": time.time()}

        @app.get("/v1/stream")
        def stream(since: int = 0, authorization: str | None = Header(None)) -> StreamingResponse:
            self._check_boundary(authorization)
            self.stream_since.append(since)
            return StreamingResponse(self._sse(since), media_type="text/event-stream")

        @app.post("/v1/boundaries/{boundary_id}/ack")
        def ack(boundary_id: str, body: dict, authorization: str | None = Header(None)) -> dict:
            if self._check_boundary(authorization) != boundary_id:
                raise HTTPException(403, "wrong boundary")
            self.acks.append({"boundary_id": boundary_id, **body})
            return {"ok": True}

        @app.post("/v1/evidence/records")
        def records(body: dict, authorization: str | None = Header(None)) -> dict:
            self._check_boundary(authorization)
            if self.fail_evidence:
                raise HTTPException(503, "evidence store down")
            for record in body["records"]:
                self.records[record["record_id"]] = record
            return {"accepted": len(body["records"])}

        @app.post("/v1/evidence/outcomes")
        def outcomes(body: dict, authorization: str | None = Header(None)) -> dict:
            self._check_boundary(authorization)
            if self.fail_evidence:
                raise HTTPException(503, "evidence store down")
            for outcome in body["outcomes"]:
                self.outcomes[outcome["outcome_id"]] = outcome
            return {"accepted": len(body["outcomes"])}

        @app.post("/v1/sightings")
        async def sightings(request: Request, authorization: str | None = Header(None)) -> dict:
            self._check_boundary(authorization)
            self.sightings.append(await request.json())
            return {"ok": True}

        return app

    def _sse(self, since: int):
        generation = self._generation
        sent = since
        last_heartbeat = 0.0
        while not self._closed and generation == self._generation:
            if not self.paused:
                for event in list(self.events):
                    if event.seq > sent:
                        yield f"event: change\ndata: {json.dumps(event.model_dump(mode='json'))}\n\n"
                        sent = event.seq
                if time.time() - last_heartbeat >= self.heartbeat_seconds:
                    last_heartbeat = time.time()
                    yield f"event: heartbeat\ndata: {json.dumps({'head_seq': self.head_seq, 'time': time.time()})}\n\n"
            time.sleep(0.02)


class ServerThread:
    """Run an ASGI app with uvicorn in a background thread on a free local port."""

    def __init__(self, app) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off"))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True)

    def __enter__(self) -> "ServerThread":
        self.thread.start()
        deadline = time.time() + 5
        while not self.server.started:
            if time.time() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.01)
        return self

    def __exit__(self, *exc) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


def wait_for(condition, timeout: float = 3.0, interval: float = 0.02) -> bool:
    """Poll ``condition()`` until it is true or ``timeout`` passes. Returns the last value."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(interval)
    return bool(condition())
