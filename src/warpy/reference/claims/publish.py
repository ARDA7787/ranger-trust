"""Publish one approved Ranger bundle after boundaries stop serving its predecessor."""

import math
import os
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import httpx
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from warpy.core.bundle import PolicyBundle
from warpy.ranger.admin import RangerAdmin
from warpy.ranger.pdp import RangerPdpClient
from warpy.reference.claims.trino_reader import TrinoReader

PublicationMode = Literal["approve", "rollback", "sync"]
# One publication at a time because Ranger service instances are shared.
_PUBLICATION_LOCK = 1463898721
# An acknowledgement may have been lost. Wait out the full authority bound
# before trusting the expiry of the last lease that a boundary reported.
_LEASE_BOUND_SECONDS = 30.0


@dataclass(frozen=True)
class RangerServices:
    """Explicit configuration shared by startup and operator publication."""

    admin_url: str
    admin_user: str
    admin_password: str = field(repr=False)
    pdp_url: str
    pdp_bearer_token: str | None = field(repr=False)
    trino_url: str
    trino_signing_key_file: str
    trino_ca_file: str
    database_url: str = field(repr=False)

    @classmethod
    def from_environment(cls) -> "RangerServices":
        return cls(
            admin_url=_required_env("WARPY_RANGER_URL"),
            admin_user=_required_env("WARPY_RANGER_USER"),
            admin_password=_required_env("WARPY_RANGER_PASSWORD"),
            pdp_url=_required_env("WARPY_RANGER_PDP_URL"),
            pdp_bearer_token=os.environ.get("WARPY_RANGER_PDP_BEARER_TOKEN") or None,
            trino_url=_required_env("WARPY_TRINO_URL"),
            trino_signing_key_file=_required_env("WARPY_TRINO_SIGNING_KEY_FILE"),
            trino_ca_file=_required_env("WARPY_TRINO_CA_FILE"),
            database_url=postgres_url("WARPY_DATABASE_URL"),
        )

    def trino_reader(self) -> TrinoReader:
        return TrinoReader(
            self.trino_url, private_key_pem=Path(self.trino_signing_key_file).read_text(),
            ca_file=self.trino_ca_file, bindings_database_url=self.database_url,
        )


def _required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value or not value.strip():
        raise ValueError(f"{name} is required for the Ranger stack")
    return value


def postgres_url(name: str) -> str:
    """Read a PostgreSQL URL without accepting a different runtime backend."""
    value = _required_env(name)
    try:
        driver = make_url(value).drivername
    except ArgumentError:
        raise ValueError(f"{name} must be a postgresql+psycopg URL") from None
    if driver != "postgresql+psycopg":
        raise ValueError(f"{name} must be a postgresql+psycopg URL")
    return value


def wait_until(fn: Callable[[], object], timeout: float = 10.0, interval: float = 0.05, what: str = "condition") -> object:
    """Retry probes until they report success or identify what did not become ready."""
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while True:
        try:
            value = fn()
            if value:
                return value
        except (httpx.HTTPError, ValueError, RuntimeError, KeyError) as exc:
            last_error = exc
        if time.monotonic() >= deadline:
            detail = f": {last_error}" if last_error else ""
            raise TimeoutError(f"timed out after {timeout}s waiting for {what}{detail}")
        time.sleep(interval)


def publish_bundle(control_url: str, token: str, bundle: PolicyBundle, *, mode: PublicationMode = "approve") -> dict:
    """Approve or republish a stored bundle, verify live Ranger, then activate it."""
    services = RangerServices.from_environment()
    with ExitStack() as resources:
        control = resources.enter_context(httpx.Client(base_url=control_url, timeout=10.0,
                                                       headers={"Authorization": f"Bearer {token}"}))
        admin = RangerAdmin(services.admin_url, services.admin_user, services.admin_password, trino_service="trino")
        resources.callback(admin.close)
        pdp = RangerPdpClient(services.pdp_url, bearer_token=services.pdp_bearer_token)
        resources.callback(pdp.close)
        reader = services.trino_reader()
        resources.callback(reader.close)
        connection = resources.enter_context(reader.engine.begin())
        locked = connection.scalar(text("SELECT pg_try_advisory_xact_lock(:lock_id)"), {"lock_id": _PUBLICATION_LOCK})
        if not locked:
            raise RuntimeError("another Ranger policy publication is running")
        return _publish(control, admin, pdp, reader, bundle, mode)


def _publish(
    control: httpx.Client, admin: RangerAdmin, pdp: RangerPdpClient,
    reader: TrinoReader, bundle: PolicyBundle, mode: PublicationMode,
) -> dict:
    base = f"/v1/policy-bundles/{bundle.tenant}"
    version_path = f"{base}/{bundle.version}"
    stored = PolicyBundle.model_validate(_body(control.get(f"{version_path}/bundle")))
    if stored.version != bundle.version or stored.content_digest() != bundle.content_digest():
        raise ValueError("the stored bundle differs from the requested publication")
    history = _body(control.get(base))
    status = next((row for row in history if row["version"] == bundle.version), None)
    if status is None:
        raise ValueError("the requested bundle is missing from publication history")
    if mode == "approve":
        if status["status"] == "proposed":
            _body(control.post(f"{version_path}/approve"))
        elif status["status"] != "approved":
            raise ValueError("approve requires a proposed or approved bundle")
    elif mode == "rollback":
        if status["activated_at"] is None:
            raise ValueError("rollback requires a previously active bundle")
    elif mode == "sync":
        if status["status"] not in {"active", "paused"}:
            raise ValueError("sync requires an active or paused bundle")
    else:
        raise ValueError(f"unknown publication mode: {mode}")

    pause = _body(control.post(f"{base}/pause"))
    if pause["status"] != "paused" or pause["tenant"] != bundle.tenant:
        raise RuntimeError("control did not confirm the policy pause")
    if pause["version"] is not None:
        _await_pause(control, bundle.tenant, pause["seq"])
    if mode == "rollback":
        _body(control.post(f"{version_path}/rollback"))

    changes = admin.apply(stored)
    policy_versions = admin.policy_versions(stored)
    if not policy_versions:
        raise ValueError("Ranger Admin returned no verified policy revisions")
    candidate = stored.model_copy(update={"ranger_policy_versions": policy_versions})
    wait_until(lambda: pdp.ready(candidate), timeout=60, interval=0.5, what="Ranger PDP policy activation")

    def trino_ready() -> bool:
        reader.verify_revision(candidate)
        return True

    wait_until(trino_ready, timeout=60, interval=0.5, what="Trino Ranger policy activation")
    if admin.policy_versions(stored) != policy_versions:
        raise RuntimeError("Ranger policies changed during publication")
    result = _body(control.post(f"{version_path}/activate", json={"ranger_policy_versions": policy_versions}))
    if (result["tenant"], result["version"], result["status"]) != (bundle.tenant, bundle.version, "active"):
        raise RuntimeError("control did not confirm the verified policy activation")
    return {**result, "changes": changes}


def _await_pause(control: httpx.Client, tenant: str, seq: int) -> None:
    lease_deadline = time.monotonic() + _LEASE_BOUND_SECONDS

    def paused() -> bool:
        boundaries = _body(control.get("/v1/boundaries"))
        awaiting = []
        for boundary in boundaries:
            if (boundary["last_ack_seq"] or 0) >= seq and tenant not in boundary["policy_versions"]:
                continue
            awaiting.append(boundary)
        if not awaiting:
            return True
        if time.monotonic() < lease_deadline:
            return False
        now = time.time()
        return all(_reported_lease_expired(boundary, tenant, seq, now) for boundary in awaiting)

    wait_until(paused, timeout=_LEASE_BOUND_SECONDS + 5, interval=0.25, what="the old Ranger bundle to stop serving")


def _reported_lease_expired(boundary: dict, tenant: str, seq: int, now: float) -> bool:
    if (boundary["last_ack_seq"] or 0) >= seq and tenant in boundary["policy_versions"]:
        return False
    until = boundary["lease_until"]
    if until is None:
        return True
    offset = (boundary["clock_offset_ms"] or 0) / 1000
    return math.isfinite(until + offset) and until + offset <= now


def _body(response: httpx.Response) -> dict | list:
    response.raise_for_status()
    return response.json()
