"""Exercise the real Ranger request and response adapter without a network server."""

import json

import httpx
import pytest

from warpy.core.bundle import AccessRequest, PolicyBundle
from warpy.ranger.pdp import RangerPdpClient


def test_posts_ranger_resource_with_context_and_validates_policy_version() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert request.url.path == "/authz/v1/authorize"
        assert request.headers["Authorization"] == "Bearer fixture"
        assert payload["user"] == {"name": "maya", "groups": ["adjusters"]}
        assert payload["access"]["resource"]["name"] == (
            "target_deployment:acme/claims/get_claim/v-claim-review/missing/v-case%3AC-184%2Fworkspace/missing"
        )
        assert payload["access"]["permissions"] == ["invoke"]
        assert payload["context"] == {
            "serviceType": "agent-tools", "serviceName": "agent-tools", "additionalInfo": {},
        }
        return httpx.Response(200, json=_allow(payload["requestId"]))

    bundle = PolicyBundle(tenant="acme", version="v1", ranger_policy_versions={"21": 3})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result, = RangerPdpClient("https://ranger", client=client, bearer_token="fixture").authorize(
            bundle, [_request()],
        )
    assert result.allowed and result.policy_id == "21" and result.policy_version == 3


@pytest.mark.parametrize("failure", ["version", "policy_id", "request_id", "missing_permission", "deny", "timeout"])
def test_ranger_failure_is_a_denial(failure: str) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if failure == "timeout":
            raise httpx.ReadTimeout("exceeded network deadline")
        payload = json.loads(request.content)
        body = _allow(payload["requestId"])
        permission = body["permissions"]["invoke"]["access"]
        match failure:
            case "version":
                permission["policy"]["version"] = 2
            case "policy_id":
                permission["policy"]["id"] = 99
            case "request_id":
                body["requestId"] = "other request"
            case "missing_permission":
                del body["permissions"]
            case "deny":
                permission["decision"] = "DENY"
        return httpx.Response(200, json=body)

    bundle = PolicyBundle(tenant="acme", version="v1", ranger_policy_versions={"21": 3})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        decision, = RangerPdpClient("https://ranger", client=client, bearer_token="fixture").authorize(bundle, [_request()])
    assert decision.allowed is False


def _request() -> AccessRequest:
    return AccessRequest(
        service="agent-tools", user="maya", groups=["adjusters"], access="invoke",
        resource={"tenant": "acme", "server": "claims", "tool": "get_claim"},
        context={"purpose": "claim-review", "recipient": "case:C-184/workspace"},
    )


def _allow(request_id: str) -> dict:
    return {
        "requestId": request_id, "decision": "ALLOW",
        "permissions": {"invoke": {"access": {"decision": "ALLOW", "policy": {"id": 21, "version": 3}}}},
    }


def test_only_loopback_http_defaults_to_the_compose_identity() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Forwarded-User"] == "warpy"
        return httpx.Response(200, json=_allow(json.loads(request.content)["requestId"]))

    bundle = PolicyBundle(tenant="acme", version="v1", ranger_policy_versions={"21": 3})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        decision, = RangerPdpClient("http://127.0.0.1:6500", client=client).authorize(
            bundle, [_request()],
        )
        assert decision.allowed
        with pytest.raises(ValueError, match="configure authentication"):
            RangerPdpClient("https://ranger.example", client=client)
