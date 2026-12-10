"""One boundary denial representation keeps evidence and public errors aligned."""

from warpy.core.behavior import BehaviorAnnotation, BehaviorEvaluation
from warpy.core.bundle import PolicyOrigin


def denial_fields(behavior: BehaviorAnnotation | None, origin: PolicyOrigin | None) -> dict:
    """Serialize additive public error fields when the decision carries them."""
    fields = {}
    if behavior is not None:
        if behavior.rule is not None:
            fields["rule"] = behavior.rule
        if behavior.containment is not None:
            fields["containment"] = behavior.containment.model_dump(mode="json")
    if origin is not None:
        fields["policy_origin"] = origin
    return fields


class Denied(Exception):
    """A pipeline check failed with a stable public reason code."""

    def __init__(
        self, reason: str, detail: str, op_hash: str | None = None, *,
        behavior: BehaviorAnnotation | None = None, policy_origin: PolicyOrigin | None = None,
    ) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.op_hash = op_hash
        self.behavior = behavior
        self.policy_origin = policy_origin

    @property
    def error_fields(self) -> dict:
        return denial_fields(self.behavior, self.policy_origin)

    @classmethod
    def from_behavior(cls, evaluation: BehaviorEvaluation, *, enforced: bool) -> "Denied":
        return cls(
            "behavior_limit", evaluation.detail,
            behavior=BehaviorAnnotation(
                rule=evaluation.rule, observed=evaluation.observed, limit=evaluation.limit,
                limit_source=evaluation.limit_source, window_seconds=evaluation.window_seconds,
                simulated_deny=not enforced,
            ),
        )
