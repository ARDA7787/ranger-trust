"""Standing-policy engines: who or what may invoke which tool or read which dataset.

Both boundaries ask the same question through one small interface,
``PolicyEngine.authorize(bundle, requests) -> results`` (one result per request,
same order). Two engines implement it:

- ``LocalPolicyEngine`` evaluates the bundle's policies in-process with
  ``warpy.core.bundle.evaluate`` (Ranger semantics: explicit deny wins, then any
  allow, otherwise deny). Used by the local stack and the tests.
- ``RangerPdpEngine`` asks an Apache Ranger 2.9 PDP server. The policies then live
  in Ranger (published by ``warpy apply``); the bundle argument is not used to decide.

Both fail closed: any error, timeout or unreadable answer is a deny.
"""

import logging
import time
from typing import Protocol

import httpx

from warpy.core.bundle import AccessRequest, AccessResult, PolicyBundle, evaluate

log = logging.getLogger(__name__)


class PolicyEngine(Protocol):
    def authorize(self, bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        """Return one AccessResult per request, in the same order. Never raises for a deny."""
        ...


class LocalPolicyEngine:
    """Evaluate the bundle's standing policies in-process."""

    def authorize(self, bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        return [evaluate(bundle.policies, request) for request in requests]


class RangerPdpEngine:
    """Ask an Apache Ranger 2.9 PDP server (``POST /authz/v1/authorizeMulti``).

    Ranger's multi-request carries ONE user with many accesses, while warpy asks
    about two different users (the subject and the deployment). So we send one
    ``authorizeMulti`` call per distinct (service, user, groups, context) and map
    the answers back to the original order.

    ``service_map`` maps a warpy service name ("agent-tools", "agent-data") to the
    Ranger service instance that holds its policies; by default they are equal.
    """

    def __init__(
        self,
        url: str,
        service_map: dict[str, str] | None = None,
        *,
        timeout: float = 2.0,
        headers: dict[str, str] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.service_map = service_map or {}
        self.headers = headers or {}
        self._client = client or httpx.Client(timeout=timeout)

    def authorize(self, bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        results: list[AccessResult | None] = [None] * len(requests)
        groups: dict[str, list[int]] = {}
        for index, request in enumerate(requests):
            key = request.model_dump_json(include={"service", "user", "groups", "context"})
            groups.setdefault(key, []).append(index)
        for indexes in groups.values():
            batch = [requests[i] for i in indexes]
            for i, result in zip(indexes, self._authorize_batch(batch), strict=True):
                results[i] = result
        return [r for r in results if r is not None]

    def _authorize_batch(self, batch: list[AccessRequest]) -> list[AccessResult]:
        """One authorizeMulti call; on any problem every request in the batch is denied."""
        try:
            body = to_ranger_multi_request(batch, self.service_map)
            response = self._client.post(f"{self.url}/authz/v1/authorizeMulti", json=body, headers=self.headers)
            response.raise_for_status()
            return from_ranger_multi_result(response.json(), batch)
        except Exception as exc:  # timeouts, connection errors, bad JSON, unexpected shapes: all deny
            log.warning("Ranger PDP call failed, denying: %s", exc)
            return [AccessResult(allowed=False, reason=f"policy engine unavailable: {exc}") for _ in batch]


# ----- wire mapping ---------------------------------------------------------------
#
# Verify against Ranger 2.9 PDP before production. The shapes below follow the
# apache-ranger 0.0.13 Python client (RangerMultiAuthzRequest / RangerMultiAuthzResult
# in apache_ranger.model.ranger_authz). The least certain part is the resource
# name format: we send "<leaf type>:<value>.<value>..." with the values in
# hierarchy order (e.g. "tool:acme.claims.get_claim"), which is how Ranger's
# resource-name parser joins hierarchical resources for its built-in services.

# Resource hierarchy per warpy service, outermost first.
_HIERARCHY = {
    "agent-tools": ["tenant", "server", "tool"],
    "agent-data": ["tenant", "dataset"],
}


def to_ranger_multi_request(batch: list[AccessRequest], service_map: dict[str, str]) -> dict:
    """Build a Ranger ``RangerMultiAuthzRequest`` for requests sharing one user and context."""
    first = batch[0]
    accesses = []
    for request in batch:
        hierarchy = _HIERARCHY[request.service]
        values = [request.resource[level] for level in hierarchy]
        if any("." in value for value in values):
            raise ValueError(f"resource value contains '.', cannot be encoded for Ranger: {values}")
        accesses.append(
            {
                "resource": {"name": f"{hierarchy[-1]}:{'.'.join(values)}"},
                "action": request.access,
                "permissions": [request.access],
            }
        )
    return {
        "requestId": f"warpy-{time.time_ns()}",
        "user": {"name": first.user, "groups": list(first.groups)},
        "accesses": accesses,
        "context": {
            "serviceType": first.service,
            "serviceName": service_map.get(first.service, first.service),
            "accessTime": int(time.time() * 1000),
            "additionalInfo": dict(first.context),
        },
    }


def from_ranger_multi_result(body: dict, batch: list[AccessRequest]) -> list[AccessResult]:
    """Read a Ranger ``RangerMultiAuthzResult``: one RangerAuthzResult per access, in order.

    Only ``decision == "ALLOW"`` allows; NOT_DETERMINED, PARTIAL, DENY or anything
    unexpected denies. Raises ValueError if the answer count does not match.
    """
    answers = body.get("accesses")
    if not isinstance(answers, list) or len(answers) != len(batch):
        raise ValueError("Ranger PDP returned a different number of results than requests")
    results = []
    for request, answer in zip(batch, answers, strict=True):
        decision = answer.get("decision")
        permission = (answer.get("permissions") or {}).get(request.access) or {}
        policy = (permission.get("access") or {}).get("policy") or {}
        policy_id = str(policy["id"]) if policy.get("id") is not None else None
        allowed = decision == "ALLOW"
        reason = f"Ranger {decision or 'no decision'}" + (f" by policy {policy_id}" if policy_id else "")
        results.append(AccessResult(allowed=allowed, policy_id=policy_id, reason=reason))
    return results
