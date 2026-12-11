"""Exercise the real Ranger request and response adapter without a network server."""

import json

import httpx
import pytest

from warpy.core.bundle import AccessRequest, PolicyBundle, PolicyOrigin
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
    assert result.origin == "allowed"


@pytest.mark.parametrize(
    ("failure", "expected_origin"),
    [
        ("version", "pdp_stale_revision"),
        ("stale_deny", "pdp_stale_revision"),
        ("policy_id", "pdp_stale_revision"),
        ("request_id", "pdp_invalid_reply"),
        ("missing_permission", "pdp_invalid_reply"),
        ("missing_policy", "pdp_invalid_reply"),
        ("malformed_deny", "pdp_invalid_reply"),
        ("different_decision", "pdp_invalid_reply"),
        ("undetermined", "pdp_invalid_reply"),
        ("not_json", "pdp_invalid_reply"),
        ("deny", "policy_denied"),
        ("timeout", "pdp_timeout"),
        ("connect", "pdp_unreachable"),
        ("http_status", "pdp_unreachable"),
    ],
)
def test_ranger_denials_have_typed_origins(failure: str, expected_origin: PolicyOrigin) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if failure == "timeout":
            raise httpx.ReadTimeout("exceeded network deadline")
        if failure == "connect":
            raise httpx.ConnectError("cannot connect")
        if failure == "http_status":
            return httpx.Response(503)
        if failure == "not_json":
            return httpx.Response(200, text="invalid JSON")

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
            case "missing_policy":
                del permission["policy"]
            case "malformed_deny":
                body["decision"] = "DENY"
                del body["permissions"]
            case "different_decision":
                permission["decision"] = "DENY"
            case "undetermined":
                permission["decision"] = body["decision"] = "NOT_DETERMINED"
            case "deny" | "stale_deny":
                permission["decision"] = body["decision"] = "DENY"
                if failure == "stale_deny":
                    permission["policy"]["version"] = 2
        return httpx.Response(200, json=body)

    bundle = PolicyBundle(tenant="acme", version="v1", ranger_policy_versions={"21": 3})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result, = RangerPdpClient("https://ranger", client=client, bearer_token="fixture").authorize(bundle, [_request()])
    assert result.allowed is False
    assert result.origin == expected_origin


@pytest.mark.parametrize(
    "updates",
    [{"user": ""}, {"resource": {"tenant": "other"}}, {"context": {}}, {"access": "delegate", "context": {}}],
)
def test_missing_identity_or_context_denies_before_sending(updates: dict) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        pytest.fail("A request lacking its identity or required context must never leave the client")

    bundle = PolicyBundle(tenant="acme", version="v1", ranger_policy_versions={"21": 3})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        pdp = RangerPdpClient("https://ranger", client=client, bearer_token="fixture")
        result, = pdp.authorize(bundle, [_request().model_copy(update=updates)])
    assert result.allowed is False
    assert result.origin == "missing_identity"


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
