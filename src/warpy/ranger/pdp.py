"""Ask Apache Ranger 2.9 for standing authorization decisions.

Use one request per subject and operation so we can match each response by
request ID. Warpy checks grant and operation constraints separately.
"""

from __future__ import annotations

from collections.abc import Mapping
from ipaddress import ip_address
from urllib.parse import quote
from uuid import uuid4

import httpx
from pydantic import BaseModel, StrictInt, StrictStr

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, AccessRequest, AccessResult, PolicyBundle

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
    decision: StrictStr
    policy: _Policy | None = None


class _Permission(BaseModel):
    access: _Access


class _RangerReply(BaseModel):
    requestId: StrictStr
    decision: StrictStr
    permissions: dict[str, _Permission] = {}


class RangerPdpClient:
    """Call a configured Ranger PDP and require recognized policy metadata on allows."""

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
            response = self._client.post(self._url, json=payload, headers=self._headers, timeout=self._timeout)
            response.raise_for_status()
            result = _RangerReply.model_validate_json(response.content)
            if result.requestId != payload["requestId"]:
                raise ValueError("Ranger returned a different request ID")
            if result.decision != "ALLOW":
                return AccessResult(allowed=False, reason="Ranger denied the requested permission")
            access = result.permissions[request.access].access
            policy = access.policy
            if access.decision != "ALLOW" or policy is None or policy.id < 0 or policy.version < 0:
                raise ValueError("Ranger allow is missing a matching permission and policy version")
            policy_id = str(policy.id)
            if bundle.ranger_policy_versions.get(policy_id) != policy.version:
                return AccessResult(allowed=False, reason="Ranger policy version does not match the active bundle")
            return AccessResult(
                allowed=True, reason="Ranger allowed the requested permission",
                policy_id=policy_id, policy_version=policy.version,
            )
        except (httpx.HTTPError, ValueError, KeyError):
            return AccessResult(allowed=False, reason="Ranger authorization is unavailable or invalid")


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _request_body(tenant: str, request: AccessRequest) -> dict:
    if request.resource.get("tenant") != tenant:
        raise ValueError("Ranger request tenant differs from its policy bundle")
    levels = RESOURCE_LEVELS[request.service]
    access_types = {"invoke", "delegate"} if request.service == TOOLS_SERVICE else {"select"}
    if request.access == "probe" and request.user == POLICY_PROBE_USER:
        access_types.add("probe")
    if request.access not in access_types:
        raise ValueError("unknown Ranger permission")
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
