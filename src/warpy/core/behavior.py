"""Resolve governed limits and evaluate a candidate from explicit time and committed usage.

Storage and synchronization belong to the caller. The same rules can therefore
be applied on a preview and repeated inside the transaction that admits work.
"""

from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat

from warpy.core.behavior_config import BaselineEntry, BehaviorConfig, BehaviorDefaults, DeviationConfig
from warpy.core.bundle import PolicyBundle, PolicyOrigin

SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 3600
SECONDS_PER_DAY = 86400


class EffectiveBehavior(BehaviorDefaults):
    tool_calls_per_hour: int | None = None
    calls_per_day: int | None = None
    active_hours_windows: list[tuple[int, int]] = []
    deviation: DeviationConfig = DeviationConfig()
    baseline: BaselineEntry | None = None
    sources: dict[str, str] = {}


class BehaviorFlag(BaseModel):
    feature: str
    kind: Literal["ratio_exceeded", "unseen_tool"]
    observed: float | str
    baseline: float | None = None
    threshold: float | None = None
    ratio: float | None = None
    tool: str | None = None
    baseline_version: str | None = None
    detail: str = ""


class ContainmentInfo(BaseModel):
    anomaly_id: str
    run_id: str
    action: Literal["local_contain"] = "local_contain"
    triggered_rule: str
    denial_count: int
    denial_limit: int
    contained_at: float


class BehaviorAnnotation(BaseModel):
    rule: str | None = None
    observed: int | float | None = None
    limit: int | float | None = None
    limit_source: str | None = None
    window_seconds: int | None = None
    strike_added: bool = False
    denial_count: int | None = None
    denial_limit: int | None = None
    containment: ContainmentInfo | None = None
    flags: list[BehaviorFlag] = []
    baseline_key: str | None = None
    simulated_deny: bool = False


class AnomalyReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    anomaly_id: str
    decision_id: str
    boundary_id: str
    detected_at: FiniteFloat
    tenant: str
    run_id: str
    grant_id: str
    workflow_id: str
    policy_version: str | None = None
    rule: str
    action: Literal["flag", "contain"]
    observed: FiniteFloat
    threshold: FiniteFloat
    detail: Annotated[str, Field(max_length=512)] = ""


class AnomalyRecord(AnomalyReport):
    committed_at: FiniteFloat
    mandate_id: str | None = None
    action_taken: Literal["flagged", "run_suspended", "mandate_suspended", "none"]
    revocation_id: str | None = None


class BehaviorCandidate(BaseModel):
    boundary: Literal["gateway", "data", "control"]
    tenant: str
    purpose: str
    purpose_version: int
    mandate_id: str | None = None
    tool: str | None = None
    resource: str | None = None
    locally_contained: bool = False
    is_child_exchange: bool = False
    baseline_entry: BaselineEntry | None = None


class UsageSnapshot(BaseModel):
    calls_in_minute: int = 0
    calls_in_workflow: int = 0
    distinct_resources_in_workflow: int = 0
    resource_seen: bool = False
    tool_calls_in_hour: int = 0
    reads_in_operation: int = 0
    children_in_workflow: int = 0
    mandate_calls_today: int = 0
    denials_in_minute: int = 0
    same_op_approval_denials_in_minute: int = 0


class BehaviorEvaluation(BaseModel):
    allowed: bool
    reason: str | None = None
    rule: str | None = None
    observed: int | float | None = None
    limit: int | float | None = None
    limit_source: str | None = None
    window_seconds: int | None = None
    detail: str = ""
    flags: list[BehaviorFlag] = []
    baseline_key: str | None = None


_BUILT_INS = BehaviorConfig()


def effective_behavior(
    bundle: PolicyBundle | None, *, purpose: str | None = None, tool: str | None = None,
    mandate_id: str | None = None, purpose_version: int | None = None,
) -> EffectiveBehavior:
    """Replace shared values by purpose, then tighten caps and intersect schedules."""
    config = bundle.behavior if bundle is not None and bundle.behavior is not None else _BUILT_INS
    caps = config.defaults.model_dump()
    sources = {
        name: "builtin" if value == getattr(_BUILT_INS.defaults, name) else "defaults"
        for name, value in caps.items()
    }
    windows = []
    selectors = (
        (config.purposes.get(purpose), f"purpose:{purpose}", True),
        (config.mandates.get(mandate_id), f"mandate:{mandate_id}", False),
        (config.tools.get(tool), f"tool:{tool}", False),
    )
    schedule_sources = []
    for settings, source, replaces in selectors:
        if settings is None:
            continue
        for name, value in settings.model_dump(exclude_none=True).items():
            if name == "active_hours_utc":
                windows.append(value)
                schedule_sources.append(source)
            elif replaces or name not in caps or value < caps[name]:
                caps[name] = value
                sources[name] = source
    if schedule_sources:
        sources["active_hours_utc"] = " & ".join(schedule_sources)
    return EffectiveBehavior(
        **caps,
        active_hours_windows=windows,
        sources=sources,
        deviation=config.deviation.model_copy(deep=True),
        baseline=config.baselines.get(f"{purpose}@{purpose_version}"),
    )


def is_within_active_hours(windows: list[tuple[int, int]], now: float) -> bool:
    """Require membership in every half-open UTC window, including overnight ones."""
    hour = int((now % SECONDS_PER_DAY) // SECONDS_PER_HOUR)
    return all(start <= hour < end if start < end else hour >= start or hour < end for start, end in windows)


def utc_day(now: float) -> str:
    """Return the UTC calendar-day key used by the mandate budget."""
    return datetime.fromtimestamp(int(now // 1), tz=UTC).date().isoformat()


def evaluate_candidate(
    candidate: BehaviorCandidate, usage_snapshot: UsageSnapshot, now: float, *,
    effective: EffectiveBehavior | None = None, bundle: PolicyBundle | None = None,
) -> BehaviorEvaluation:
    """Check the applicable declared limits in contractual decision order."""
    limits = effective if effective is not None else effective_behavior(
        bundle, purpose=candidate.purpose, tool=candidate.tool, mandate_id=candidate.mandate_id,
        purpose_version=candidate.purpose_version,
    )
    if candidate.locally_contained:
        return BehaviorEvaluation(
            allowed=False, reason="behavior_limit", rule="local_containment", detail="run is locally contained",
        )
    child_exchange = candidate.boundary == "control" and candidate.is_child_exchange
    scheduled = candidate.boundary != "control" or (candidate.mandate_id is not None and not child_exchange)
    if scheduled and not is_within_active_hours(limits.active_hours_windows, now):
        return BehaviorEvaluation(
            allowed=False, reason="behavior_limit", rule="active_hours_utc",
            limit_source=limits.sources.get("active_hours_utc"), detail="outside configured UTC active hours",
        )

    usage = usage_snapshot
    if candidate.boundary == "gateway":
        checks = [
            ("calls_per_minute", usage.calls_in_minute + 1, SECONDS_PER_MINUTE),
            ("calls_per_workflow", usage.calls_in_workflow + 1, None),
        ]
        if candidate.resource is not None and not usage.resource_seen:
            checks.append(("distinct_resources_per_workflow", usage.distinct_resources_in_workflow + 1, None))
        checks.append(("tool_calls_per_hour", usage.tool_calls_in_hour + 1, SECONDS_PER_HOUR))
        if candidate.mandate_id is not None:
            checks.append(("calls_per_day", usage.mandate_calls_today + 1, None))
    elif candidate.boundary == "data":
        checks = [("reads_per_operation", usage.reads_in_operation + 1, None)]
    else:
        checks = [("children_per_workflow", usage.children_in_workflow + 1, None)] if child_exchange else []

    for rule, observed, window in checks:
        cap = getattr(limits, rule)
        if cap is not None and observed > cap:
            return BehaviorEvaluation(
                allowed=False, reason="behavior_limit", rule=rule, observed=observed, limit=cap,
                limit_source=limits.sources.get(rule), window_seconds=window, detail=f"{rule}: {observed} exceeds {cap}",
            )
    return BehaviorEvaluation(allowed=True)


def is_qualifying_denial(
    reason: str, *, policy_origin: PolicyOrigin | None = None, rule: str | None = None,
    same_op_approval_denials_in_minute: int = 0,
) -> bool:
    """Classify a final denial after the caller verifies identity and enforcement mode."""
    if reason in {"policy_denied", "deployment_denied"}:
        return policy_origin in {"policy_denied", "deployment_denied"}
    if reason == "approval_required":
        return same_op_approval_denials_in_minute > 0
    if reason == "behavior_limit":
        return rule in {
            "calls_per_minute", "calls_per_workflow", "distinct_resources_per_workflow",
            "tool_calls_per_hour", "reads_per_operation", "calls_per_day", "learned_deny",
        }
    return reason in {"unknown_tool", "bad_arguments", "out_of_scope", "purpose_mismatch", "read_mismatch", "dataset_denied"}


def learned_deny_threshold(
    feature: str, p99: float, declared_cap: int | None, deviation: DeviationConfig,
) -> int | None:
    """Calculate the optional tightening for an already eligible learned feature."""
    floor = deviation.deny_floors.get(feature)
    if floor is None or p99 <= 0 or declared_cap is None:
        return None
    return int(min(declared_cap, max(floor, deviation.deny_ratio * p99)))
