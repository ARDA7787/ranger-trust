"""The MCP gateway: allow, every deny reason of CONTRACTS §5, observe mode, outcomes and cancellation."""

import json
import threading
import time

import httpx
import pytest

from warpy.core import events
from warpy.core.evidence import verify_chain
from warpy.core.tokens import generate_private_key_pem
from warpy.enforce.credentials import verify_operation_credential
from warpy.enforce.gateway import create_gateway_app

from tests.enforce.fake_control import wait_for
from tests.enforce.fixtures import MAYA_SCOPE, grant_state
from tests.enforce.world import World, run_in_thread


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def denied(response: dict) -> tuple[str, str]:
    error = response["error"]
    assert error["code"] == -32003, error
    assert error["message"] == f"warpy denied: {error['data']['reason']}"
    return error["data"]["reason"], error["data"]["detail"]


def records(world: World, reason: str):
    return [r for r in world.log.records() if r.reason == reason]


# ----- allow ----------------------------------------------------------------------


def test_allowed_call_is_recorded_dispatched_and_confirmed(world):
    response = world.call("g-maya", "get_claim", {"case_id": "C-184"}, operation_id="op_client_1")
    result = response["result"]
    assert result["content"][0]["text"] == "called get_claim"
    assert result["_meta"]["warpy/operation_id"] == "op_client_1"

    upstream = world.upstream_calls[0]
    assert str(upstream.url) == "http://claims-mcp/mcp"
    assert upstream.headers["Idempotency-Key"] == "op_client_1"
    assert json.loads(upstream.content)["params"] == {"name": "get_claim", "arguments": {"case_id": "C-184"}}
    credential = upstream.headers["Authorization"].removeprefix("Bearer ")
    claims = verify_operation_credential(credential, _boundary_jwks(world), "claims-data")
    assert claims.grant_id == "g-maya" and claims.tool == "claims/get_claim" and claims.resource == "case:C-184"

    [record] = world.log.records_for_operation("op_client_1")
    assert record.verdict == "allow" and record.reason == "allowed" and record.enforced is True
    assert record.workflow_id == "g-maya" and record.grant_chain == ["g-maya"]
    assert record.subject == "maya" and record.deployment_id == "dep-claims-assistant" and record.run_id == "run-maya"
    assert record.purpose == "claim-review" and record.purpose_version == 3
    assert record.policy_version == "v1"
    assert record.policy_ids == ["101", "102"]
    assert record.authority.seq == world.control.head_seq and record.authority.fresh
    assert record.request_digest == claims.request_digest
    assert record.latency_ms > 0
    assert world.statuses("op_client_1") == ["dispatched", "confirmed"]
    assert verify_chain(world.log.records()) == []


def test_delegated_child_is_allowed_with_its_chain(world):
    response = world.call("g-spec", "read_documents", {"case_id": "C-184"})
    assert "result" in response, response
    [record] = world.log.records()
    assert record.grant_chain == ["g-spec", "g-maya"] and record.workflow_id == "g-maya"
    assert record.deployment_id == "dep-doc-specialist" and record.subject == "maya"


def test_mandate_grant_is_allowed(world):
    response = world.call("g-night", "get_claim", {"case_id": "C-201"})
    assert "result" in response, response
    assert world.log.records()[0].mandate_id == "mdt-nightly-quality"


# ----- deny reasons, in pipeline order -------------------------------------------


def test_invalid_token_is_denied_recorded_and_sighted(world):
    for token in ["not-a-jwt", world.token("g-maya", audience="someone-else"), world.token("g-maya", key_pem=generate_private_key_pem())]:
        reason, _ = denied(world.call(None, "get_claim", {"case_id": "C-184"}, token=token))
        assert reason == "invalid_token"
    assert denied(world.call(None, "get_claim", {"case_id": "C-184"}))[0] == "invalid_token"  # no token at all
    assert len(records(world, "invalid_token")) == 4
    assert world.upstream_calls == []
    assert wait_for(lambda: len(world.control.sightings) == 4)
    assert {s["kind"] for s in world.control.sightings} == {"invalid_token", "missing_token"}
    assert world.control.sightings[1]["tenant"] == "acme"  # the claimed tenant of a verifiable-looking token


def test_stale_authority(tmp_path):
    world = World(tmp_path, lease_seconds=0.2)
    time.sleep(0.25)
    assert denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))[0] == "stale_authority"


def test_never_synced_replica_is_stale(tmp_path):
    world = World(tmp_path, sync=False)
    assert denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))[0] == "stale_authority"


def test_grant_inactive_after_revocation_cascades_to_child(world):
    world.control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya"], "revocation_id": "rvk_1", "reason": "withdrawn"})
    world.sync()
    reason, detail = denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))
    assert (reason, detail) == ("grant_inactive", "grant g-maya is revoked")
    assert denied(world.call("g-spec", "get_claim", {"case_id": "C-184"}))[0] == "grant_inactive"
    # Dev on the same shared deployment keeps working.
    assert "result" in world.call("g-dev", "get_claim", {"case_id": "C-200"})


def test_gateway_requires_configured_ranger(world):
    with pytest.raises(ValueError, match="requires a Ranger PDP URL"):
        create_gateway_app(world.settings)


def test_ranger_unavailable_prevents_dispatch(world, monkeypatch):
    def unavailable(bundle, requests):
        raise httpx.ConnectError("Ranger is unavailable")

    monkeypatch.setattr(world.ranger, "authorize", unavailable)
    assert denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))[0] == "policy_denied"
    assert world.upstream_calls == []


def test_revocation_while_ranger_is_authorizing_prevents_dispatch(world, monkeypatch):
    authorize = world.ranger.authorize

    def revoke_during_decision(bundle, requests):
        results = authorize(bundle, requests)
        world.control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya"], "revocation_id": "rvk_1", "reason": "withdrawn"})
        world.sync()
        return results

    monkeypatch.setattr(world.ranger, "authorize", revoke_during_decision)
    assert denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))[0] == "grant_inactive"
    assert world.upstream_calls == []


def test_policy_unavailable(tmp_path):
    world = World(tmp_path, with_bundle=False)
    assert denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))[0] == "policy_unavailable"


def test_unknown_tool(world):
    assert denied(world.call("g-maya", "delete_claim", {"case_id": "C-184"}))[0] == "unknown_tool"


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("get_claim", {}),  # missing
        ("get_claim", {"case_id": "C-184", "extra": 1}),  # unknown name
        ("get_claim", {"case_id": 184}),  # wrong type
        ("approve_payment", {"case_id": "C-184", "amount": True}),  # a bool is not a number
        ("get_claim", ["C-184"]),  # not an object
    ],
)
def test_bad_arguments(world, tool, arguments):
    assert denied(world.call("g-maya", tool, arguments))[0] == "bad_arguments"


def test_out_of_scope(world):
    reason, detail = denied(world.call("g-maya", "get_claim", {"case_id": "C-200"}))
    assert (reason, detail) == ("out_of_scope", "resource 'case:C-200' not in grant scope")


def test_out_of_scope_checks_every_ancestor(world):
    # A child whose own scope is (wrongly) broader than its parent: the parent still bounds it.
    world.control.add(events.RUN_UPDATED, {"run_id": "run-wide", "tenant": "acme", "deployment_id": "dep-doc-specialist", "parent_run_id": "run-maya"})
    wide = MAYA_SCOPE.model_copy(update={"resources": ["case:*"]})
    world.control.add(events.GRANT_ISSUED, grant_state("g-wide-child", "maya", "dep-doc-specialist", "run-wide", wide, parent="g-maya", root="g-maya"))
    world.sync()
    reason, detail = denied(world.call("g-wide-child", "get_claim", {"case_id": "C-185"}))
    assert reason == "out_of_scope" and "ancestor grant g-maya" in detail


def _add_wide_grant(world):
    world.control.add(events.RUN_UPDATED, {"run_id": "run-w", "tenant": "acme", "deployment_id": "dep-claims-assistant"})
    scope = MAYA_SCOPE.model_copy(update={"tools": ["claims/*"], "recipients": ["*"]})
    world.control.add(events.GRANT_ISSUED, grant_state("g-w", "maya", "dep-claims-assistant", "run-w", scope))
    world.sync()


def test_purpose_mismatch_tool(world):
    _add_wide_grant(world)
    reason, detail = denied(world.call("g-w", "export_case", {"case_id": "C-184", "recipient": "agent"}))
    assert reason == "purpose_mismatch" and "export_case" in detail


def test_purpose_mismatch_recipient(world):
    _add_wide_grant(world)
    args = {"case_id": "C-184", "recipient": "someone@example.com", "summary": "hi"}
    reason, detail = denied(world.call("g-w", "send_summary", args))
    assert reason == "purpose_mismatch" and "someone@example.com" in detail


def test_policy_denied_for_subject(world):
    assert denied(world.call("g-ed", "get_claim", {"case_id": "C-184"}))[0] == "policy_denied"


def test_deployment_denied(world):
    # Maya may read documents, but the shared assistant deployment may not.
    assert denied(world.call("g-maya", "read_documents", {"case_id": "C-184"}))[0] == "deployment_denied"


def test_approval_required_then_allowed_after_approval(world):
    response = world.call("g-maya", "approve_payment", {"case_id": "C-184", "amount": 100})
    assert denied(response)[0] == "approval_required"
    op_hash = response["error"]["data"]["op_hash"]
    assert op_hash.startswith("sha256:")

    world.control.add(events.APPROVAL_GRANTED, {"tenant": "acme", "op_hash": op_hash, "approver": "bob", "expires_at": time.time() + 600})
    world.sync()
    # 100.0 canonicalizes to 100: the approval binds the canonical operation.
    assert "result" in world.call("g-maya", "approve_payment", {"case_id": "C-184", "amount": 100.0})
    # A changed argument is a different operation.
    assert denied(world.call("g-maya", "approve_payment", {"case_id": "C-184", "amount": 999}))[0] == "approval_required"


def test_expired_approval_does_not_count(world):
    response = world.call("g-maya", "approve_payment", {"case_id": "C-184", "amount": 5})
    op_hash = response["error"]["data"]["op_hash"]
    world.control.add(events.APPROVAL_GRANTED, {"tenant": "acme", "op_hash": op_hash, "approver": "bob", "expires_at": time.time() - 1})
    world.sync()
    assert denied(world.call("g-maya", "approve_payment", {"case_id": "C-184", "amount": 5}))[0] == "approval_required"


def test_evidence_write_failure_blocks_dispatch(world):
    world.log.close()
    reason, _ = denied(world.call("g-maya", "get_claim", {"case_id": "C-184"}))
    assert reason == "evidence_unavailable"
    assert world.upstream_calls == []


def test_every_deny_is_recorded(world):
    world.call("g-maya", "get_claim", {"case_id": "C-200"})
    world.call("g-ed", "get_claim", {"case_id": "C-184"})
    assert [r.reason for r in world.log.records()] == ["out_of_scope", "policy_denied"]
    assert all(r.verdict == "deny" and r.enforced for r in world.log.records())


# ----- observe mode -------------------------------------------------------------------


def test_observe_mode_records_deny_without_dispatch(tmp_path):
    world = World(tmp_path, mode="observe")
    response = world.call("g-maya", "get_claim", {"case_id": "C-200"})
    assert response["result"]["verdict"] == "deny"
    assert response["result"]["_meta"]["warpy/observe"] is True
    [record] = world.log.records()
    assert (record.verdict, record.reason, record.enforced, record.coverage) == ("deny", "out_of_scope", False, "observable")
    assert world.upstream_calls == []


def test_observe_mode_records_allow_without_dispatch(tmp_path):
    world = World(tmp_path, mode="observe")
    result = world.call("g-maya", "get_claim", {"case_id": "C-184"})["result"]
    assert result["verdict"] == "allow"
    assert world.upstream_calls == []


def test_observe_mode_never_dispatches_invalid_tokens(tmp_path):
    world = World(tmp_path, mode="observe")
    assert denied(world.call(None, "get_claim", {"case_id": "C-184"}, token="garbage"))[0] == "invalid_token"
    assert world.upstream_calls == []


# ----- upstream outcomes ----------------------------------------------------------------


def test_upstream_timeout_is_outcome_unknown(world):
    def timeout(request):
        raise httpx.ReadTimeout("too slow", request=request)

    world.upstream_handler = timeout
    response = world.call("g-maya", "get_claim", {"case_id": "C-184"}, operation_id="op_slow")
    assert response["error"]["data"]["reason"] == "upstream_error"
    assert world.statuses("op_slow") == ["dispatched", "outcome_unknown"]


def test_upstream_unreachable_is_failed(world):
    def refuse(request):
        raise httpx.ConnectError("refused", request=request)

    world.upstream_handler = refuse
    response = world.call("g-maya", "get_claim", {"case_id": "C-184"}, operation_id="op_down")
    assert response["error"]["data"]["reason"] == "upstream_error"
    assert world.statuses("op_down") == ["dispatched", "failed"]


def test_upstream_jsonrpc_error_is_failed_and_passed_through(world):
    world.upstream_handler = lambda request: httpx.Response(200, json={"jsonrpc": "2.0", "id": "x", "error": {"code": -32000, "message": "boom"}})
    response = world.call("g-maya", "get_claim", {"case_id": "C-184"}, operation_id="op_err")
    assert response["error"]["message"] == "boom" and response["error"]["data"]["operation_id"] == "op_err"
    assert world.statuses("op_err") == ["dispatched", "failed"]


def test_revocation_during_call_records_cancel_failed(world):
    entered, release = threading.Event(), threading.Event()

    def slow(request):
        entered.set()
        release.wait(5)
        return World.default_upstream(request)

    world.upstream_handler = slow
    thread, box = run_in_thread(lambda: world.call("g-spec", "get_claim", {"case_id": "C-184"}, operation_id="op_inflight"))
    assert entered.wait(5)
    world.control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya", "g-spec"], "revocation_id": "rvk_9", "reason": "withdrawn"})
    world.sync()
    release.set()
    thread.join(5)
    assert "result" in box[0]  # the upstream call had already been dispatched
    statuses = world.statuses("op_inflight")
    assert statuses == ["dispatched", "cancel_failed", "confirmed"]
    cancel = world.log.outcomes_for_operation("op_inflight")[1]
    assert cancel.detail["detail"] == "not supported by upstream"


# ----- other methods ---------------------------------------------------------------


def test_initialize_tools_list_and_healthz(world):
    init = world.rpc("initialize")["result"]
    assert init["protocolVersion"] == "2025-06-18" and init["serverInfo"]["name"] == "warpy-gateway"
    tools = world.rpc("tools/list", token=world.token("g-maya"))["result"]["tools"]
    assert sorted(t["name"] for t in tools) == ["approve_payment", "get_claim", "read_documents", "send_summary"]
    spec_tools = world.rpc("tools/list", token=world.token("g-spec"))["result"]["tools"]
    assert sorted(t["name"] for t in spec_tools) == ["get_claim", "read_documents"]
    assert tools[0]["inputSchema"]["type"] == "object"
    assert world.rpc("tools/list", token="garbage")["error"]["data"]["reason"] == "invalid_token"

    health = world.client.get("/healthz").json()
    assert health["ok"] and health["fresh"] and health["seq"] == world.control.head_seq
    assert health["policy_versions"] == {"acme": "v1"} and health["mode"] == "enforce"


def test_bad_operation_id_and_unknown_method(world):
    response = world.call("g-maya", "get_claim", {"case_id": "C-184"}, operation_id="bad id with spaces")
    assert response["error"]["code"] == -32602
    assert world.rpc("resources/list")["error"]["code"] == -32601


def _boundary_jwks(world: World) -> dict:
    return world.control_client().get("/v1/boundaries/jwks").json()
