"""Verify declared limits at normal tool and read entry points using durable boundary files."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import httpx
import pytest

from tests.enforce.fixtures import acme_bundle
from tests.enforce.test_data import DATA, DataWorld
from tests.enforce.world import World
from warpy.core import events
from warpy.core.behavior_config import BehaviorConfig
from warpy.core.bundle import AccessResult
from warpy.core.evidence import verify_chain
from warpy.core.scope import Scope
from warpy.enforce.decide import Denied
from warpy.enforce.evidence_log import EvidenceLog

ARGS = {"case_id": "C-184"}


def configure(world: World | DataWorld, **settings: object) -> None:
    bundle = acme_bundle()
    bundle.behavior = BehaviorConfig.model_validate(settings)
    world.control.add(events.POLICY_ACTIVATED, {"tenant": "acme", "bundle": bundle.model_dump(mode="json")})
    world.replica.sync_once()


def test_competing_calls_commit_one_remaining_slot_and_reused_operation_id_is_charged(tmp_path, monkeypatch) -> None:
    world = World(tmp_path)
    configure(world, defaults={"calls_per_minute": 2})
    assert "result" in world.call("g-maya", "get_claim", ARGS, operation_id="retry")
    barrier = Barrier(2)
    authorize = world.ranger.authorize

    def synchronize(*args) -> list[AccessResult]:
        barrier.wait(timeout=5)
        return authorize(*args)

    monkeypatch.setattr(world.ranger, "authorize", synchronize)

    def call() -> dict:
        return world.call("g-maya", "get_claim", ARGS, operation_id="retry")

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _: call(), range(2)))
    error = next(reply["error"]["data"] for reply in replies if "error" in reply)
    assert error["reason"] == "behavior_limit" and error["rule"] == "calls_per_minute"
    assert len(world.upstream_calls) == 2
    records = world.log.records_for_operation("retry")
    assert [record.verdict for record in records] == ["allow", "allow", "deny"]
    assert records[-1].behavior.observed == 3 and records[-1].behavior.denial_count == 1
    assert verify_chain(records) == []


def test_failed_decision_append_rolls_back_admission_and_containment(tmp_path) -> None:
    world = World(tmp_path)
    configure(world, defaults={"calls_per_workflow": 1, "denials_per_minute": 1})

    def fail_commit() -> None:
        world.log._db.execute(
            "CREATE TRIGGER reject_record BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT, 'write failed'); END;"
        )

    fail_commit()
    reply = world.call("g-maya", "get_claim", ARGS)
    assert reply["error"]["data"]["reason"] == "evidence_unavailable"
    assert world.log.records() == []
    assert world.upstream_calls == []
    world.log._db.execute("DROP TRIGGER reject_record")
    assert "result" in world.call("g-maya", "get_claim", ARGS)
    fail_commit()
    assert world.call("g-maya", "get_claim", ARGS)["error"]["data"]["reason"] == "evidence_unavailable"
    for table in ("local_blocks", "anomaly_outbox"):
        assert world.log._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)
    world.log._db.execute("DROP TRIGGER reject_record")
    denied = world.call("g-maya", "get_claim", ARGS)["error"]["data"]
    assert denied["containment"]["denial_count"] == 1
    assert denied["rule"] == "calls_per_workflow"
    assert len(world.upstream_calls) == 1
    assert verify_chain(world.log.records()) == []


def test_restart_retains_usage_across_nonmonotonic_event_times_and_report_retries(tmp_path) -> None:
    world = World(tmp_path)
    configure(world, defaults={"calls_per_minute": 1, "calls_per_workflow": 2, "denials_per_minute": 1})
    gateway = world.app.state.gateway
    moment = 180.0
    gateway.decider.clock = lambda: moment
    assert "result" in world.call("g-maya", "get_claim", ARGS)
    moment = 90.0
    assert "result" in world.call("g-maya", "get_claim", ARGS)
    path = world.log.path
    world.log.close()
    world.log = gateway.evidence = gateway.decider.log = EvidenceLog(path)
    assert world.log.guard_ready
    moment = 240.0
    denial = world.call("g-maya", "get_claim", ARGS)["error"]["data"]
    assert denial["rule"] == "calls_per_workflow"
    anomaly_id = denial["containment"]["anomaly_id"]
    world.log.close()
    world.log = gateway.evidence = gateway.decider.log = EvidenceLog(path)
    assert world.log.guard_ready
    assert world.call("g-spec", "get_claim", ARGS)["error"]["data"]["rule"] == "local_containment"
    assert "result" in world.call("g-dev", "get_claim", {"case_id": "C-200"})

    deliveries = []

    def receiver(request: httpx.Request) -> httpx.Response:
        deliveries.append(json.loads(request.content))
        assert request.url.path == "/v1/anomalies"
        assert request.headers["Authorization"] == "Bearer boundary-assertion"
        if len(deliveries) == 1:
            raise httpx.ReadTimeout("acknowledgment lost")
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(receiver)) as client:
        with pytest.raises(httpx.ReadTimeout):
            world.log.report_anomalies_once("http://testserver", lambda: "boundary-assertion", client)
        assert world.log.report_anomalies_once("http://testserver", lambda: "boundary-assertion", client) == 1
        assert world.log.report_anomalies_once("http://testserver", lambda: "boundary-assertion", client) == 0
    assert deliveries[0] == deliveries[1] and deliveries[1]["anomaly_id"] == anomaly_id
    assert world.call("g-maya", "get_claim", ARGS)["error"]["data"]["rule"] == "local_containment"


def test_missing_guard_event_fails_closed_at_reopen(tmp_path) -> None:
    world = World(tmp_path)
    assert "result" in world.call("g-maya", "get_claim", ARGS)
    world.log._db.execute("DELETE FROM behavior_events")
    path = world.log.path
    world.log.close()
    gateway = world.app.state.gateway
    world.log = gateway.evidence = gateway.decider.log = EvidenceLog(path)
    assert not world.log.guard_ready
    assert world.call(None, "get_claim", ARGS)["error"]["data"]["reason"] == "invalid_token"
    assert world.call("g-maya", "unknown", ARGS)["error"]["data"]["reason"] == "guard_unavailable"
    assert len(world.upstream_calls) == 1


def test_pending_approval_exemption_uses_exact_operation_and_durable_window(tmp_path) -> None:
    world = World(tmp_path)
    configure(world, defaults={"denials_per_minute": 1})
    for amount in (10, 20):
        denial = world.call("g-maya", "approve_payment", {**ARGS, "amount": amount})["error"]["data"]
        assert denial["reason"] == "approval_required" and "containment" not in denial
    last = world.call("g-maya", "approve_payment", {**ARGS, "amount": 10})["error"]["data"]
    assert last["reason"] == "approval_required" and last["containment"]["denial_count"] == 1
    assert [record.behavior.strike_added for record in world.log.records()] == [False, False, True]


def test_only_genuine_policy_refusal_counts_a_strike(tmp_path, monkeypatch) -> None:
    world = World(tmp_path)
    configure(world, defaults={"denials_per_minute": 1})
    def timeout(*args) -> list[AccessResult]:
        raise httpx.ReadTimeout("policy timed out")

    monkeypatch.setattr(world.ranger, "authorize", timeout)
    timeout_error = world.call("g-maya", "get_claim", ARGS)["error"]["data"]
    assert timeout_error["reason"] == "policy_denied" and timeout_error["policy_origin"] == "pdp_timeout"
    assert not world.log.records()[-1].behavior.strike_added

    def deny(*args) -> list[AccessResult]:
        return [
            AccessResult(allowed=True, reason="allowed", origin="allowed"),
            AccessResult(allowed=False, reason="denied", origin="policy_denied"),
        ]

    monkeypatch.setattr(world.ranger, "authorize", deny)
    explicit = world.call("g-maya", "get_claim", ARGS)["error"]["data"]
    assert explicit["reason"] == explicit["policy_origin"] == "deployment_denied"
    assert explicit["containment"]["triggered_rule"] == "deployment_denied"
    assert world.upstream_calls == []


def test_stale_policy_refusal_does_not_contain_a_run(tmp_path, monkeypatch) -> None:
    world = World(tmp_path)
    configure(world, defaults={"denials_per_minute": 1})

    def deny_after_revocation(*args) -> list[AccessResult]:
        world.control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya"], "reason": "revoked", "revocation_id": "rvk_1"})
        world.sync()
        return [AccessResult(allowed=False, reason="denied", origin="policy_denied")] * 2

    monkeypatch.setattr(world.ranger, "authorize", deny_after_revocation)
    assert world.call("g-maya", "get_claim", ARGS)["error"]["data"]["reason"] == "grant_inactive"
    assert world.log.records()[-1].behavior is None
    assert world.log._db.execute("SELECT COUNT(*) FROM anomaly_outbox").fetchone() == (0,)


def test_observe_keeps_budget_separate_and_never_contains(tmp_path) -> None:
    world = World(tmp_path, mode="observe")
    configure(world, defaults={"calls_per_minute": 1, "denials_per_minute": 1})
    assert world.call("g-maya", "get_claim", ARGS)["result"]["verdict"] == "allow"
    for _ in range(2):
        simulated = world.call("g-maya", "get_claim", ARGS)["result"]
        assert simulated["reason"] == "behavior_limit" and simulated["rule"] == "calls_per_minute"
    assert world.log.records()[-1].behavior.simulated_deny
    assert not world.log.records()[-1].behavior.strike_added
    assert world.log._db.execute("SELECT COUNT(*) FROM anomaly_outbox").fetchone() == (0,)
    world.app.state.gateway.decider.mode = "enforce"
    assert "result" in world.call("g-maya", "get_claim", ARGS)
    assert len(world.upstream_calls) == 1


def test_reads_charge_per_issuing_gateway_and_rechecks_are_free(tmp_path) -> None:
    world = DataWorld(tmp_path)
    credential = world.credential("g-maya")
    for _ in range(3):
        decision = world.read(credential)
        assert decision.allowed
        for _ in range(2):
            assert world.decider.check_before_read(decision).version == "v1"
    blocked = world.read(credential)
    assert not blocked.allowed and blocked.error_fields["rule"] == "reads_per_operation"
    assert blocked.record.behavior.observed == 4
    assert blocked.record.behavior.strike_added
    world.decider.gateway_ids = frozenset((DATA, "gateway-1"))
    assert world.read(world.credential("g-maya", kid=DATA, key=world.data_key)).allowed


def test_schedule_rechecks_before_read_and_dispatch_do_not_add_strikes(tmp_path) -> None:
    gateway_path = tmp_path / "gateway"
    gateway_path.mkdir()
    gateway = World(gateway_path)
    data = DataWorld(tmp_path)
    for world in (data, gateway):
        configure(world, purposes={"claim-review": {"active_hours_utc": [22, 2]}})
    moment = 7199.9
    gateway_decider = gateway.app.state.gateway.decider
    gateway_decider.clock = data.decider.clock = lambda: moment
    tool = gateway_decider.decide(gateway.token("g-maya"), "claims", "get_claim", ARGS)
    read = data.read(data.credential("g-maya"))
    assert tool.dispatch and read.allowed
    moment = 7200.0
    for recheck, decision in ((gateway_decider.check_before_dispatch, tool), (data.decider.check_before_read, read)):
        with pytest.raises(Denied, match="behavior_limit") as error:
            recheck(decision)
        assert error.value.error_fields["rule"] == "active_hours_utc"
    tool = gateway_decider.decide(gateway.token("g-maya"), "claims", "get_claim", ARGS)
    read = data.read(data.credential("g-maya"))
    for decision in (tool, read):
        assert decision.error_fields["rule"] == "active_hours_utc"
        assert decision.record.behavior.denial_count == 0
        assert not decision.record.behavior.strike_added


def test_distinct_resources_and_workflow_calls_include_child_runs(tmp_path) -> None:
    from tests.enforce.fixtures import MAYA_SCOPE, grant_state

    world = World(tmp_path)
    world.control.add(events.GRANT_ISSUED, grant_state(
        "g-maya", "maya", "dep-claims-assistant", "run-maya",
        MAYA_SCOPE.model_copy(update={"resources": ["case:*"]}),
    ))
    configure(world, defaults={"distinct_resources_per_workflow": 1, "calls_per_workflow": 2})
    assert "result" in world.call("g-maya", "get_claim", ARGS)
    reply = world.call("g-maya", "get_claim", {"case_id": "C-185"})
    assert reply["error"]["data"]["rule"] == "distinct_resources_per_workflow"
    assert "result" in world.call("g-spec", "get_claim", ARGS)
    assert world.call("g-maya", "get_claim", ARGS)["error"]["data"]["rule"] == "calls_per_workflow"


def test_mandate_day_resets_at_utc_midnight_across_its_runs(tmp_path) -> None:
    from tests.enforce.fixtures import grant_state

    world = World(tmp_path)
    world.control.add(events.RUN_UPDATED, {
        "run_id": "run-night-2", "tenant": "acme", "deployment_id": "dep-nightly-report",
    })
    world.control.add(events.GRANT_ISSUED, grant_state(
        "g-night-2", "mandate:mdt-nightly-quality", "dep-nightly-report", "run-night-2",
        Scope(tools=["claims/get_claim"], resources=["case:*"], recipients=["agent"]),
        purpose="quality-sampling", version=1, mandate_id="mdt-nightly-quality",
    ))
    configure(world, mandates={"mdt-nightly-quality": {"calls_per_day": 1}})
    moment = 86399.5
    world.app.state.gateway.decider.clock = lambda: moment
    assert "result" in world.call("g-night", "get_claim", ARGS)
    assert world.call("g-night-2", "get_claim", ARGS)["error"]["data"]["rule"] == "calls_per_day"
    moment = 86400.0
    assert "result" in world.call("g-night-2", "get_claim", ARGS)


def test_tool_hour_window_excludes_the_lower_bound(tmp_path) -> None:
    world = World(tmp_path)
    configure(world, tools={"claims/send_summary": {"tool_calls_per_hour": 1}})
    moment = 3600.0
    world.app.state.gateway.decider.clock = lambda: moment
    tool_args = {**ARGS, "recipient": "adjuster-inbox", "summary": "Test summary"}
    assert "result" in world.call("g-maya", "send_summary", tool_args)
    moment += 3599.5
    assert world.call("g-maya", "send_summary", tool_args)["error"]["data"]["rule"] == "tool_calls_per_hour"
    moment += 0.5
    assert "result" in world.call("g-maya", "send_summary", tool_args)
