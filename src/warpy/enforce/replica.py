"""A boundary's local replica of authority state, kept fresh by control's change stream.

Every decision at a boundary reads from this replica instead of calling control,
which keeps the hot path fast. The price is staleness, so the replica holds a
*freshness lease* (CONTRACTS §4, "Lease rule"):

- A current heartbeat at the applied sequence renews a bounded lease.
- When the monotonic deadline passes, the replica is stale and every decision is
  ``deny / stale_authority``. A partition therefore fails closed within one lease.
- The replica is never fresh before its first successful sync.

A background thread loads ``/v1/snapshot``, then follows ``/v1/stream?since=seq``
(Server-Sent Events). On any error it reconnects with backoff, resuming from the
seq it has applied. A snapshot older than what we already applied is ignored, so
a lagging control replica can never roll back a revocation.

A second thread acknowledges progress (``POST /v1/boundaries/{id}/ack``) soon
after events are applied, and periodically, so operators can see which boundaries
have applied a revocation.
"""

import json
import logging
import math
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import httpx

from warpy.core import events
from warpy.core.events import Event, Heartbeat
from warpy.core.evidence import AuthorityCheckpoint
from warpy.core.state import AuthorityState
from warpy.enforce.auth import boundary_headers

log = logging.getLogger(__name__)

RevokedListener = Callable[[list[str]], None]


class ReplicaError(Exception):
    """Control returned something the replica cannot use."""


class Replica:
    """Authority state for one boundary, plus its freshness lease."""

    def __init__(
        self,
        control_url: str,
        boundary_id: str,
        key_pem: str,
        lease_seconds: float = 10.0,
        *,
        on_revoked: RevokedListener | None = None,
        client: httpx.Client | None = None,
        ack_interval: float = 5.0,
        stream_read_timeout: float = 5.0,
    ) -> None:
        self.control_url = control_url.rstrip("/")
        self.boundary_id = boundary_id
        self.key_pem = key_pem
        self.lease_seconds = lease_seconds
        self.ack_interval = ack_interval
        self.state = AuthorityState()
        # Decisions hold this lock while they read ``state``; event application holds it while writing.
        self.lock = threading.RLock()
        self.lease_until = 0.0
        self._lease_deadline = 0.0
        self._last_heartbeat_at = 0.0
        self.clock_offset_ms = 0.0
        self._synced = False
        self._client = client or httpx.Client(timeout=httpx.Timeout(5.0, read=stream_read_timeout))
        self._revoked_listeners: list[RevokedListener] = [on_revoked] if on_revoked else []
        self._stop = threading.Event()
        self._ack_wanted = threading.Event()
        self._threads: list[threading.Thread] = []

    # ----- reading -------------------------------------------------------------

    def is_fresh(self) -> bool:
        """True if the replica has synced and its lease has not expired."""
        with self.lock:
            return self._synced and time.monotonic() < self._lease_deadline

    def checkpoint(self) -> AuthorityCheckpoint:
        """What this replica knows right now, for the decision record."""
        with self.lock:
            return AuthorityCheckpoint(seq=self.state.seq, lease_until=self.lease_until, fresh=self.is_fresh())

    def policy_versions(self) -> dict[str, str]:
        """Active bundle version per tenant."""
        with self.lock:
            return {tenant: bundle.version for tenant, bundle in self.state.bundles.items()}

    @contextmanager
    def locked(self) -> Iterator[AuthorityState]:
        """``with replica.locked() as state:`` read a consistent view of the state."""
        with self.lock:
            yield self.state

    def add_revoked_listener(self, listener: RevokedListener) -> None:
        """Call ``listener(grant_ids)`` after a ``grant.revoked`` event is applied (e.g. to cancel in-flight work)."""
        self._revoked_listeners.append(listener)

    # ----- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Start following control in the background (snapshot, then stream, forever)."""
        self._stop.clear()
        for target, name in [(self._follow_loop, "stream"), (self._ack_loop, "ack")]:
            thread = threading.Thread(target=target, name=f"replica-{self.boundary_id}-{name}", daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        """Stop the background threads.

        The stream reader notices the stop flag on the next line it receives
        (control sends a heartbeat every second), so this returns within about a
        second. We do not close the connection from this thread: closing an httpx
        stream while another thread reads it can leave the reader stuck.
        """
        self._stop.set()
        self._ack_wanted.set()
        for thread in self._threads:
            thread.join(timeout=5.0)
        self._threads.clear()

    # ----- syncing -------------------------------------------------------------

    def load_snapshot(self) -> bool:
        """Fetch ``/v1/snapshot`` and adopt it unless it is older than what we applied.

        Returns True if the snapshot was adopted.
        """
        response = self._client.get(f"{self.control_url}/v1/snapshot", headers=self._headers())
        response.raise_for_status()
        body = response.json()
        snapshot = AuthorityState.model_validate(body["state"])
        if int(body["seq"]) != snapshot.seq:
            raise ReplicaError(f"snapshot seq {body['seq']} does not match its state seq {snapshot.seq}")
        with self.lock:
            if snapshot.seq < self.state.seq:
                log.warning("ignoring snapshot at seq %s: already applied seq %s", snapshot.seq, self.state.seq)
                self._synced = True
                return False
            self.state = snapshot
            self._synced = True
        self._ack_wanted.set()
        return True

    def sync_once(self) -> int:
        """Catch up through ``/v1/changes`` (no stream). Returns the number of events applied.

        Loads the snapshot first if this replica has never synced. Renews the
        lease if, at the end, we have applied everything up to control's head.
        """
        if not self._synced:
            self.load_snapshot()
        applied = 0
        while True:
            body = self._fetch_changes()
            batch = [Event.model_validate(item) for item in body["events"]]
            applied += self.apply_events(batch)
            if not batch:
                self.on_heartbeat(Heartbeat.model_validate(body))
                return applied

    def _fetch_changes(self) -> dict:
        response = self._client.get(
            f"{self.control_url}/v1/changes",
            params={"since": self.state.seq, "limit": 1000},
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    def ensure_known(self, grant_id: str) -> None:
        """Catch up once if ``grant_id`` is not in the replica yet.

        A run usually calls the gateway milliseconds after control issued its
        grant, sometimes before the stream delivered ``grant.issued``. Pulling
        ``/v1/changes`` once closes that race. It can only ADD knowledge: a grant
        that is still unknown afterwards is denied as before (fail closed), and
        any error here is ignored for the same reason. A stale replica is left
        alone: freshness only comes from the stream's heartbeats, never from this
        shortcut.
        """
        if not self.is_fresh():
            return
        with self.locked() as state:
            if grant_id in state.grants:
                return
        try:
            body = self._fetch_changes()
            self.apply_events([Event.model_validate(item) for item in body["events"]])
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            log.debug("replica %s could not catch up on a new grant: %s", self.boundary_id, exc)

    def apply_events(self, batch: list[Event]) -> int:
        """Apply events in order; notify revocation listeners outside the lock."""
        revoked: list[str] = []
        applied = 0
        with self.lock:
            for event in batch:
                if self.state.apply(event):
                    applied += 1
                    if event.type == events.GRANT_REVOKED:
                        revoked.extend(event.data.get("grant_ids", []))
        if applied:
            self._ack_wanted.set()
        if revoked:
            self._notify_revoked(revoked)
        return applied

    def on_heartbeat(self, heartbeat: Heartbeat) -> None:
        """Give a current heartbeat only the unelapsed part of a freshness lease."""
        with self.lock:
            if not self._synced or heartbeat.head_seq != self.state.seq:
                return
            now = time.time()
            age = now - heartbeat.time
            if (
                not math.isfinite(age)
                or abs(age) >= self.lease_seconds
                or heartbeat.time <= self._last_heartbeat_at
            ):
                return
            remaining = self.lease_seconds - max(age, 0.0)
            self._last_heartbeat_at = heartbeat.time
            self._lease_deadline = time.monotonic() + remaining
            self.lease_until = now + remaining
            self.clock_offset_ms = round(-age * 1000, 1)

    def send_ack(self) -> None:
        """Tell control how far we are, which bundle versions we run, and our lease."""
        with self.lock:
            body = {
                "seq": self.state.seq,
                "policy_versions": {tenant: bundle.version for tenant, bundle in self.state.bundles.items()},
                "lease_until": self.lease_until,
                "clock_offset_ms": self.clock_offset_ms,
            }
        response = self._client.post(
            f"{self.control_url}/v1/boundaries/{self.boundary_id}/ack", json=body, headers=self._headers()
        )
        response.raise_for_status()

    # ----- background threads --------------------------------------------------

    def _follow_loop(self) -> None:
        """Snapshot once, then stream forever; reconnect with backoff on any error."""
        backoff = 0.2
        while not self._stop.is_set():
            try:
                if not self._synced:
                    self.load_snapshot()
                self._stream_once()
                backoff = 0.2  # a clean end of stream (e.g. control restarted): reconnect quickly
            except Exception as exc:  # any failure: the lease protects us while we retry
                if self._stop.is_set():
                    return
                log.warning("replica %s: stream error, retrying in %.1fs: %s", self.boundary_id, backoff, exc)
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 5.0)

    def _stream_once(self) -> None:
        """Follow ``/v1/stream?since=<applied seq>`` until it ends or we are stopped."""
        url = f"{self.control_url}/v1/stream"
        with self._client.stream("GET", url, params={"since": self.state.seq}, headers=self._headers()) as response:
            response.raise_for_status()
            for event_type, data in _parse_sse(response.iter_lines()):
                if self._stop.is_set():
                    return
                self._handle_sse(event_type, data)

    def _handle_sse(self, event_type: str, data: str) -> None:
        payload = json.loads(data)
        if event_type == "change":
            self.apply_events([Event.model_validate(payload)])
        elif event_type == "heartbeat":
            self.on_heartbeat(Heartbeat.model_validate(payload))
        else:
            log.debug("ignoring unknown SSE event %r", event_type)

    def _ack_loop(self) -> None:
        """Ack soon after events are applied (coalesced), and every ``ack_interval`` seconds."""
        while not self._stop.is_set():
            self._ack_wanted.wait(timeout=self.ack_interval)
            self._ack_wanted.clear()
            if self._stop.is_set() or not self._synced:
                continue
            try:
                self.send_ack()
            except Exception as exc:  # acks are best effort; the next one carries the same information
                log.warning("replica %s: ack failed: %s", self.boundary_id, exc)

    # ----- helpers -------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        return boundary_headers(self.boundary_id, self.key_pem)

    def _notify_revoked(self, grant_ids: list[str]) -> None:
        for listener in self._revoked_listeners:
            try:
                listener(grant_ids)
            except Exception:
                log.exception("revocation listener failed for grants %s", grant_ids)


def _parse_sse(lines: Iterator[str]) -> Iterator[tuple[str, str]]:
    """Turn SSE text lines into ``(event, data)`` pairs. Comment lines (":...") are skipped."""
    event_type, data_lines = "message", []
    for line in lines:
        if line == "":
            if data_lines:
                yield event_type, "\n".join(data_lines)
            event_type, data_lines = "message", []
        elif line.startswith(":"):
            continue
        elif line.startswith("event:"):
            event_type = line[len("event:") :].strip()
        elif line.startswith("data:"):
            data_lines.append(line[len("data:") :].lstrip())
