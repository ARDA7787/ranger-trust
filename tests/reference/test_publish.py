"""Verify publication ordering with recorded control and Ranger responses."""

import json
from unittest.mock import Mock

import httpx
import pytest

from warpy.core.bundle import PolicyBundle
from warpy.reference.claims.publish import _publish
from warpy.reference.claims.trino_reader import TrinoReadError


def test_pause_is_acknowledged_and_live_revisions_verified_before_activation() -> None:
    bundle = PolicyBundle(tenant="acme", version="v2")
    actions: list[str] = []

    def control_reply(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        match path.removeprefix("/v1/policy-bundles/acme"):
            case "/v2/bundle":
                response = bundle.model_dump(mode="json")
            case "":
                response = [{"version": "v2", "status": "proposed"}]
            case "/v2/approve":
                actions.append("approve")
                response = {"status": "approved"}
            case "/pause":
                actions.append("pause")
                response = {"tenant": "acme", "version": "v1", "status": "paused", "seq": 14}
            case "/v2/activate":
                actions.append("activate")
                assert json.loads(request.content) == {"ranger_policy_versions": {"12": 4}}
                response = {"tenant": "acme", "version": "v2", "status": "active"}
            case _:
                assert path == "/v1/boundaries"
                actions.append("ack")
                response = [{"last_ack_seq": 14, "policy_versions": {}}]
        return httpx.Response(200, json=response)

    admin, pdp, trino = Mock(), Mock(), Mock()
    admin.apply.side_effect = lambda _: actions.append("apply") or {"agent-tools": ["changed"]}
    admin.policy_versions.side_effect = lambda _: actions.append("versions") or {"12": 4}
    def pdp_ready(candidate: PolicyBundle) -> bool:
        actions.append("pdp")
        return candidate.ranger_policy_versions == {"12": 4}

    pdp.ready.side_effect = pdp_ready
    trino.verify_revision.side_effect = lambda _: actions.append("trino")
    with httpx.Client(base_url="http://control", transport=httpx.MockTransport(control_reply)) as control:
        result = _publish(control, admin, pdp, trino, bundle, "approve")
    assert result["status"] == "active"
    assert actions == ["approve", "pause", "ack", "apply", "versions", "pdp", "trino", "versions", "activate"]


def test_failed_native_verification_leaves_control_paused(monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = PolicyBundle(tenant="acme", version="v2")

    def wait_now(probe, **kwargs):
        return probe()

    monkeypatch.setattr("warpy.reference.claims.publish.wait_until", wait_now)

    def control_reply(request: httpx.Request) -> httpx.Response:
        match request.url.path.removeprefix("/v1/policy-bundles/acme"):
            case "/v2/bundle":
                return httpx.Response(200, json=bundle.model_dump(mode="json"))
            case "":
                return httpx.Response(200, json=[{"version": "v2", "status": "approved"}])
            case "/pause":
                return httpx.Response(200, json={"tenant": "acme", "version": None, "status": "paused", "seq": 0})
        raise AssertionError(f"unexpected request: {request.url.path}")

    admin, pdp, trino = Mock(), Mock(), Mock()
    admin.policy_versions.return_value = {"12": 4}
    pdp.ready.return_value = True
    trino.verify_revision.side_effect = TrinoReadError("policy version is stale")
    with httpx.Client(base_url="http://control", transport=httpx.MockTransport(control_reply)) as control:
        with pytest.raises(TrinoReadError, match="policy version is stale"):
            _publish(control, admin, pdp, trino, bundle, "approve")
