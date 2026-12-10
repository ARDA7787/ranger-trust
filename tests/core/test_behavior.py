"""Contract vectors for deterministic limits and upgrade-compatible wire encoding."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from warpy.core.behavior import (
    AnomalyReport,
    BehaviorAnnotation,
    BehaviorCandidate,
    UsageSnapshot,
    effective_behavior,
    evaluate_candidate,
    is_qualifying_denial,
    is_within_active_hours,
    learned_deny_threshold,
    utc_day,
)
from warpy.core.behavior_config import BehaviorConfig, DeviationConfig
from warpy.core.bundle import PolicyBundle
from warpy.core.evidence import GENESIS_HASH, DecisionRecord, seal, verify_chain
from warpy.core.state import AuthorityState

NOW = 1764800000.0


def test_legacy_bundle_and_snapshot_round_trip() -> None:
    legacy = {
        "tenant": "acme", "version": "legacy",
        "grant_defaults": {
            "ttl_seconds": 3600, "mandate_ttl_seconds": 900, "max_depth": 2,
            "max_children": 4, "max_active_descendants": 10,
        },
        "purposes": {}, "tools": {}, "datasets": {}, "policies": [], "mandates": {}, "ranger_policy_versions": {},
    }
    bundle = PolicyBundle.model_validate(legacy)
    assert bundle.model_dump(mode="json") == legacy
    assert bundle.content_digest() == "sha256:1d5090cae48241d0b64ba7dd927ac03d1e27bcf5d0ca12236288bd296a45927a"
    snapshot = AuthorityState.model_validate({"bundles": {"acme": legacy}})
    assert snapshot.model_dump(mode="json")["bundles"] == {"acme": legacy}
    assert effective_behavior(snapshot.bundles["acme"]).calls_per_minute == 30
    explicit = PolicyBundle.model_validate({**legacy, "behavior": {}})
    lower_limit = PolicyBundle.model_validate({**legacy, "behavior": {"defaults": {"calls_per_minute": 29}}})
    assert len({bundle.content_digest(), explicit.content_digest(), lower_limit.content_digest()}) == 3


@pytest.mark.parametrize(("seal_hash", "with_detail"), [
    ("sha256:0b1aef0718448cbbd4a8226ad4de0a876d7b1de549fc9f9e650e7a5a2d395c05", True),
    ("sha256:ebdefbe6b7341bbb2af1c576f723b5288b4ac027f7997e89b5d10e10b7bd4565", False),
])
def test_historical_seals_survive_export_and_reject_changes(seal_hash: str, with_detail: bool) -> None:
    fields = {
        "record_id": "rec_l", "tenant": "acme", "boundary": "gateway", "boundary_id": "gw",
        "operation_id": "op_l", "verdict": "deny", "reason": "out_of_scope", "action": "claims/get_claim",
        "decided_at": NOW, "hash": seal_hash,
    }
    if with_detail:
        fields["detail"] = ""
    record = DecisionRecord.model_validate(fields)
    exported = record.model_dump_json()
    assert "policy_origin" not in exported and "behavior" not in exported
    assert verify_chain([DecisionRecord.model_validate_json(exported)]) == []
    for update in ({"detail": "changed"}, {"policy_origin": "policy_denied"}, {"behavior": BehaviorAnnotation()}):
        assert verify_chain([record.model_copy(update=update)])


def test_new_annotation_is_sealed() -> None:
    record = seal(DecisionRecord(
        record_id="rec_new", tenant="acme", boundary="gateway", boundary_id="gw", operation_id="op_new",
        verdict="deny", reason="policy_denied", action="claims/get_claim", decided_at=NOW,
        policy_origin="pdp_timeout", behavior=BehaviorAnnotation(denial_count=0),
    ), GENESIS_HASH)
    restored = DecisionRecord.model_validate_json(record.model_dump_json())
    assert verify_chain([restored]) == []
    restored.behavior.denial_count = 1
    assert verify_chain([restored])


def test_sparse_override_inheritance_and_tenant_bundle_selection() -> None:
    configured = PolicyBundle(tenant="acme", version="reviewed", behavior=BehaviorConfig.model_validate({
        "defaults": {"calls_per_minute": 4, "reads_per_operation": 8},
        "purposes": {"quality": {"calls_per_minute": 6, "reads_per_operation": 5, "active_hours_utc": [22, 4]}},
        "tools": {"claims/send_summary": {"tool_calls_per_hour": 5, "reads_per_operation": 2}},
        "mandates": {"nightly": {"calls_per_minute": 7, "reads_per_operation": 3, "active_hours_utc": [1, 3]}},
    }))
    snapshot = AuthorityState(bundles={
        "acme": configured, "globex": PolicyBundle(tenant="globex", version="legacy"),
    })
    selectors = {"purpose": "quality", "tool": "claims/send_summary", "mandate_id": "nightly"}
    acme = effective_behavior(snapshot.bundles["acme"], **selectors)
    globex = effective_behavior(snapshot.bundles["globex"], **selectors)
    assert acme.calls_per_minute == 6 and acme.sources["calls_per_minute"] == "purpose:quality"
    assert acme.reads_per_operation == 2 and acme.sources["reads_per_operation"] == "tool:claims/send_summary"
    assert acme.denials_per_minute == globex.denials_per_minute == 5
    assert acme.active_hours_windows == [(22, 4), (1, 3)]
    assert globex.calls_per_minute == 30 and globex.tool_calls_per_hour is None


def test_utc_windows_and_midnight() -> None:
    midnight = datetime(2026, 12, 7, tzinfo=UTC).timestamp()
    assert not is_within_active_hours([(22, 2)], midnight - 7200.001)
    assert is_within_active_hours([(22, 2)], midnight - 7200)
    assert is_within_active_hours([(22, 2), (0, 2)], midnight + 7199.999999)
    assert not is_within_active_hours([(22, 2), (0, 2)], midnight + 7200)
    assert utc_day(midnight - 0.001) == "2026-12-06"
    assert utc_day(midnight) == "2026-12-07"


def test_declared_limits_evaluate_candidate_and_keep_precedence() -> None:
    candidate = BehaviorCandidate(
        boundary="gateway", tenant="acme", purpose="review", purpose_version=3, resource="case:C-184",
    )
    usage = UsageSnapshot(calls_in_minute=29, distinct_resources_in_workflow=25, resource_seen=True)
    assert evaluate_candidate(candidate, usage, NOW).allowed
    usage.calls_in_minute += 1
    denied = evaluate_candidate(candidate, usage, NOW)
    assert (denied.rule, denied.observed, denied.limit, denied.window_seconds) == ("calls_per_minute", 31, 30, 60)
    usage.calls_in_minute = 0
    usage.resource_seen = False
    denied = evaluate_candidate(candidate, usage, NOW)
    assert (denied.rule, denied.observed, denied.limit) == ("distinct_resources_per_workflow", 26, 25)
    candidate.resource = None
    assert evaluate_candidate(candidate, usage, NOW).allowed
    usage.calls_in_workflow = 500
    bundle = PolicyBundle(tenant="acme", version="v1", behavior=BehaviorConfig.model_validate({
        "purposes": {"review": {"active_hours_utc": [2, 4]}},
    }))
    closed = datetime(2026, 12, 7, 4, tzinfo=UTC).timestamp()
    assert evaluate_candidate(candidate, usage, closed, bundle=bundle).rule == "active_hours_utc"
    candidate.locally_contained = True
    assert evaluate_candidate(candidate, usage, closed, bundle=bundle).rule == "local_containment"


def test_schedule_applies_at_use_and_only_at_mandate_root_exchange() -> None:
    bundle = PolicyBundle(tenant="acme", version="v1", behavior=BehaviorConfig.model_validate({
        "purposes": {"review": {"active_hours_utc": [2, 4]}},
    }))
    closed = datetime(2026, 12, 7, 4, tzinfo=UTC).timestamp()
    candidate = BehaviorCandidate(boundary="control", tenant="acme", purpose="review", purpose_version=3)
    usage = UsageSnapshot()
    assert evaluate_candidate(candidate, usage, closed, bundle=bundle).allowed
    candidate.mandate_id = "nightly"
    assert evaluate_candidate(candidate, usage, closed, bundle=bundle).rule == "active_hours_utc"
    candidate.is_child_exchange = True
    assert evaluate_candidate(candidate, usage, closed, bundle=bundle).allowed
    for boundary in ("gateway", "data"):
        protected_use = BehaviorCandidate(boundary=boundary, tenant="acme", purpose="review", purpose_version=3)
        assert evaluate_candidate(protected_use, usage, closed, bundle=bundle).rule == "active_hours_utc"


def test_data_and_child_issuance_consume_only_their_own_budgets() -> None:
    candidate = BehaviorCandidate(boundary="data", tenant="acme", purpose="review", purpose_version=3)
    usage = UsageSnapshot(calls_in_minute=30, reads_in_operation=2, children_in_workflow=20)
    assert evaluate_candidate(candidate, usage, NOW).allowed
    usage.reads_in_operation = 3
    denied = evaluate_candidate(candidate, usage, NOW)
    assert (denied.rule, denied.observed, denied.limit) == ("reads_per_operation", 4, 3)
    candidate.boundary = "control"
    assert evaluate_candidate(candidate, usage, NOW).allowed
    candidate.is_child_exchange = True
    denied = evaluate_candidate(candidate, usage, NOW)
    assert (denied.rule, denied.observed, denied.limit) == ("children_per_workflow", 21, 20)


@pytest.mark.parametrize(("reason", "kwargs", "qualifies"), [
    ("policy_denied", {"policy_origin": "policy_denied"}, True),
    ("policy_denied", {"policy_origin": "pdp_timeout"}, False),
    ("policy_denied", {"policy_origin": "pdp_stale_revision"}, False),
    ("policy_denied", {}, False),
    ("deployment_denied", {"policy_origin": "deployment_denied"}, True),
    ("approval_required", {}, False),
    ("approval_required", {"same_op_approval_denials_in_minute": 1}, True),
    ("behavior_limit", {"rule": "active_hours_utc"}, False),
    ("behavior_limit", {"rule": "local_containment"}, False),
    ("behavior_limit", {"rule": "calls_per_minute"}, True),
    ("guard_unavailable", {}, False),
    ("read_mismatch", {}, True),
])
def test_strike_classification(reason: str, kwargs: dict, qualifies: bool) -> None:
    assert is_qualifying_denial(reason, **kwargs) is qualifies


@pytest.mark.parametrize("invalid", [
    {"defaults": {"reads_per_operation": True}},
    {"defaults": {"calls_per_minute": 3.0}},
    {"defaults": {"calls_per_minute": "3"}},
    {"purposes": {"p": {"calls_per_day": 0}}},
    {"mandates": {"m": {"active_hours_utc": [24, 2]}}},
    {"mandates": {"m": {"active_hours_utc": [2, 2]}}},
    {"deviation": {"flag_ratio": True}},
    {"deviation": {"flag_ratio": 3}},
    {"deviation": {"deny_ratio": float("inf")}},
    {"deviation": {"deny_floors": {"seen_tools": 2}}},
])
def test_configuration_rejects_invalid_values(invalid: dict) -> None:
    with pytest.raises(ValidationError):
        BehaviorConfig.model_validate(invalid)


def test_learned_threshold_only_tightens_matching_cap() -> None:
    settings = DeviationConfig(deny_floors={"calls_per_minute": 8})
    assert learned_deny_threshold("calls_per_minute", 4.0, 30, settings) == 12
    assert learned_deny_threshold("calls_per_minute", 4.0, 9, settings) == 9
    assert learned_deny_threshold("calls_per_minute", 0.0, 30, settings) is None
    assert learned_deny_threshold("calls_per_minute", 4.0, None, settings) is None


def test_anomaly_report_rejects_mutable_or_unbounded_inputs() -> None:
    valid = {
        "anomaly_id": "anm_1", "decision_id": "rec_1", "boundary_id": "gw", "detected_at": NOW, "tenant": "acme",
        "run_id": "run_1", "grant_id": "grt_1", "workflow_id": "grt_1", "rule": "denials_per_minute",
        "action": "contain", "observed": 5, "threshold": 5,
    }
    assert AnomalyReport.model_validate(valid).observed == 5
    for invalid in ({"detail": "x" * 513}, {"observed": float("nan")}, {"mandate_id": "spoofed"}):
        with pytest.raises(ValidationError):
            AnomalyReport.model_validate(valid | invalid)
