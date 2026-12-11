"""Ask Apache Ranger 2.9 for standing authorization decisions.

Use one request per subject and operation so we can match each response by
request ID. Warpy checks grant and operation constraints separately.
"""

from __future__ import annotations

from collections.abc import Mapping
from ipaddress import ip_address
from typing import Literal
from urllib.parse import quote
from uuid import uuid4

import httpx
from pydantic import BaseModel, StrictInt, StrictStr

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, AccessRequest, AccessResult, PolicyBundle, PolicyOrigin

RESOURCE_LEVELS = {
    TOOLS_SERVICE: ("tenant", "server", "tool", "purpose", "deployment", "recipient", "target_deployment"),
    DATA_SERVICE: ("tenant", "dataset", "purpose", "deployment", "recipient"),
}
POLICY_PROBE_USER = "warpy-policy-probe"
PROBE_RESOURCES = {
    TOOLS_SERVICE: {"server": "warpy-policy-probe", "tool": "revision"},
    DATA_SERVICE: {"dataset": "warpy-policy-probe"},
}
CONTEXT_LEVELS = frozenset({"purpose", "deployment", "recipient", "target_deployment"})
_REQUIRED_CONTEXT = {"invoke": "purpose", "select": "purpose", "delegate": "target_deployment"}
_RangerDecision = Literal["ALLOW", "DENY", "NOT_DETERMINED", "PARTIAL"]


def resource_value(level: str, value: str) -> str:
    """Encode a concrete value without turning it into a wildcard or a path."""
    if not value:
        raise ValueError(f"missing Ranger resource value for {level}")
    encoded = quote(value, safe="")
    return f"v-{encoded}" if level in CONTEXT_LEVELS else encoded


def resource_pattern(level: str, value: str) -> str:
    """Encode a policy pattern, preserving only its supported trailing wildcard."""
    if value.endswith("*") and level != "tenant":
        prefix = value[:-1]
        if prefix:
            return resource_value(level, prefix) + "*"
        return "v-*" if level in CONTEXT_LEVELS else "*"
    return resource_value(level, value)


class _Policy(BaseModel):
    id: StrictInt
    version: StrictInt


class _Access(BaseModel):
    decision: _RangerDecision
    policy: _Policy | None = None


class _Permission(BaseModel):
    access: _Access


class _RangerReply(BaseModel):
    requestId: StrictStr
    decision: _RangerDecision
    permissions: dict[str, _Permission]


class _MissingIdentity(ValueError):
    """The request does not bind a caller or the authority for this operation."""


class RangerPdpClient:
    """Accept only a correlated Ranger verdict with an active policy revision."""

    def __init__(
        self,
        url: str,
        *,
        client: httpx.Client | None = None,
        headers: Mapping[str, str] | None = None,
        bearer_token: str | None = None,
        timeout: float = 2.0,
    ) -> None:
        parsed = httpx.URL(url)
        if parsed.scheme not in {"http", "https"} or not parsed.host or parsed.username or parsed.password:
            raise ValueError("Ranger PDP URL must be an HTTP(S) URL without embedded credentials")
        self._url = url.rstrip("/") + "/authz/v1/authorize"
        self._headers = dict(headers or {})
        if bearer_token:
            self._headers["Authorization"] = f"Bearer {bearer_token}"
        elif headers is None and parsed.scheme == "http" and _loopback(parsed.host):
            self._headers["X-Forwarded-User"] = "warpy"
        elif headers is None and (client is None or client.auth is None):
            raise ValueError("configure authentication for the non-local Ranger PDP")
        self._timeout = timeout
        self._client = client if client is not None else httpx.Client()
        self._owns_client = client is None

    def close(self) -> None:
        """Release the client created by this instance."""
        if self._owns_client:
            self._client.close()

    def authorize(self, bundle: PolicyBundle, requests: list[AccessRequest]) -> list[AccessResult]:
        """Return one decision per request in order. Missing or stale authority denies."""
        return [self._authorize(bundle, request) for request in requests]

    def ready(self, bundle: PolicyBundle) -> bool:
        """Confirm both PDP services can decide against this revision's probe policies."""
        return all(
            self._authorize(bundle, AccessRequest(
                service=service, access="probe", user=POLICY_PROBE_USER,
                resource={"tenant": bundle.tenant, **resources},
            )).allowed
            for service, resources in PROBE_RESOURCES.items()
        )

    def _authorize(self, bundle: PolicyBundle, request: AccessRequest) -> AccessResult:
        try:
            payload = _request_body(bundle.tenant, request)
        except _MissingIdentity:
            return _deny("missing_identity", "Ranger request is missing trusted identity or context")
        except (ValueError, KeyError):
            return _deny("pdp_invalid_reply", "Ranger authorization request is invalid")

        try:
            response = self._client.post(self._url, json=payload, headers=self._headers, timeout=self._timeout)
            response.raise_for_status()
        except httpx.TimeoutException:
            return _deny("pdp_timeout", "Ranger authorization timed out")
        except httpx.HTTPError:
            return _deny("pdp_unreachable", "Ranger authorization is unavailable")

        try:
            result = _RangerReply.model_validate_json(response.content)
            access = result.permissions[request.access].access
        except (ValueError, KeyError):
            return _deny("pdp_invalid_reply", "Ranger authorization reply is invalid")
        if result.requestId != payload["requestId"] or access.decision != result.decision:
            return _deny("pdp_invalid_reply", "Ranger authorization reply does not match the request")
        if result.decision not in {"ALLOW", "DENY"}:
            return _deny("pdp_invalid_reply", "Ranger did not return a determinate policy decision")

        # A stale refusal must fail closed without counting against the caller.
        policy = access.policy
        if policy is None or policy.id < 0 or policy.version < 0:
            return _deny("pdp_invalid_reply", "Ranger authorization has no valid policy metadata")
        policy_id = str(policy.id)
        if bundle.ranger_policy_versions.get(policy_id) != policy.version:
            return _deny("pdp_stale_revision", "Ranger policy version does not match the active bundle")
        if result.decision == "DENY":
            return _deny("policy_denied", "Ranger denied the requested permission")
        return AccessResult(
            allowed=True, origin="allowed", reason="Ranger allowed the requested permission",
            policy_id=policy_id, policy_version=policy.version,
        )


def _deny(origin: PolicyOrigin, reason: str) -> AccessResult:
    return AccessResult(allowed=False, origin=origin, reason=reason)


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _request_body(tenant: str, request: AccessRequest) -> dict:
    if not tenant or request.resource.get("tenant") != tenant or not request.user.strip():
        raise _MissingIdentity("Ranger request has no verified tenant or requester")
    levels = RESOURCE_LEVELS[request.service]
    access_types = {"invoke", "delegate"} if request.service == TOOLS_SERVICE else {"select"}
    if request.access == "probe" and request.user == POLICY_PROBE_USER:
        access_types.add("probe")
    if request.access not in access_types:
        raise ValueError("unknown Ranger permission")
    required_context = _REQUIRED_CONTEXT.get(request.access)
    if required_context and not request.context.get(required_context, "").strip():
        raise _MissingIdentity(f"Ranger request needs {required_context}")
    values = []
    for level in levels:
        source = request.context if level in CONTEXT_LEVELS else request.resource
        value = source.get(level)
        if level in CONTEXT_LEVELS and value is None:
            values.append("missing")
        else:
            values.append(resource_value(level, value or ""))
    resource_name = f"{levels[-1]}:{'/'.join(values)}"
    return {
        "requestId": uuid4().hex,
        "user": {"name": request.user, "groups": request.groups},
        "access": {
            "resource": {"name": resource_name},
            "action": request.access,
            "permissions": [request.access],
        },
        # The 2.9 embedded authorizer constructs its request context from this map.
        "context": {"serviceType": request.service, "serviceName": request.service, "additionalInfo": {}},
    }
