"""Governed behavior settings shared by the compiler, control, and boundaries."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, StrictFloat, StrictInt, ValidationInfo, field_validator, model_validator

PositiveCount = Annotated[StrictInt, Field(gt=0)]
FiniteNumber = Annotated[StrictFloat, Field(allow_inf_nan=False)]
NonNegativeNumber = Annotated[FiniteNumber, Field(ge=0)]
Hour = Annotated[StrictInt, Field(ge=0, le=23)]
HoursWindow = tuple[Hour, Hour]
LearnedFeature = Literal[
    "calls_per_minute", "calls_per_workflow", "distinct_resources_per_workflow",
    "denials_per_minute", "tool_calls_per_hour",
]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BehaviorDefaults(_Model):
    calls_per_minute: PositiveCount = 30
    denials_per_minute: PositiveCount = 5
    calls_per_workflow: PositiveCount = 500
    distinct_resources_per_workflow: PositiveCount = 25
    reads_per_operation: PositiveCount = 3
    children_per_workflow: PositiveCount = 20
    escalate_mandate_after: PositiveCount = 3


class PurposeBehavior(_Model):
    calls_per_minute: PositiveCount | None = None
    denials_per_minute: PositiveCount | None = None
    calls_per_workflow: PositiveCount | None = None
    distinct_resources_per_workflow: PositiveCount | None = None
    reads_per_operation: PositiveCount | None = None
    children_per_workflow: PositiveCount | None = None
    escalate_mandate_after: PositiveCount | None = None
    calls_per_day: PositiveCount | None = None
    active_hours_utc: HoursWindow | None = None

    @field_validator("active_hours_utc")
    @classmethod
    def validate_hours(cls, window: HoursWindow | None) -> HoursWindow | None:
        if window is not None and window[0] == window[1]:
            raise ValueError("start and end hours must differ")
        return window


class MandateBehavior(PurposeBehavior):
    """The same settings as a purpose, intersected with the resolved purpose policy."""


class ToolBehavior(_Model):
    tool_calls_per_hour: PositiveCount | None = None
    reads_per_operation: PositiveCount | None = None


class DeviationConfig(_Model):
    flag_ratio: Annotated[FiniteNumber, Field(ge=1)] = 1.5
    deny_ratio: FiniteNumber = 3.0
    min_samples: PositiveCount = 50
    deny_floors: dict[LearnedFeature, PositiveCount] = {}

    @field_validator("deny_ratio")
    @classmethod
    def validate_ratio_order(cls, deny_ratio: float, info: ValidationInfo) -> float:
        flag_ratio = info.data.get("flag_ratio")
        if flag_ratio is not None and deny_ratio <= flag_ratio:
            raise ValueError("deny_ratio must be greater than flag_ratio")
        return deny_ratio

    model_config = ConfigDict(extra="forbid", validate_default=True)


class BaselineP99(_Model):
    calls_per_minute: NonNegativeNumber | None = None
    calls_per_workflow: NonNegativeNumber | None = None
    distinct_resources_per_workflow: NonNegativeNumber | None = None
    denials_per_minute: NonNegativeNumber | None = None
    tool_calls_per_hour: dict[str, NonNegativeNumber] = {}


class BaselineEntry(_Model):
    feature_version: Annotated[str, Field(min_length=1)] = "v1"
    sample_count: PositiveCount
    window_start: FiniteFloat
    window_end: FiniteFloat
    p99: BaselineP99
    seen_tools: list[str] = []
    tool_samples: dict[str, PositiveCount] = {}

    @model_validator(mode="after")
    def validate_window(self) -> "BaselineEntry":
        if self.window_end < self.window_start:
            raise ValueError("window_end must be at or after window_start")
        return self


class BehaviorConfig(_Model):
    defaults: BehaviorDefaults = BehaviorDefaults()
    purposes: dict[str, PurposeBehavior] = {}
    tools: dict[str, ToolBehavior] = {}
    mandates: dict[str, MandateBehavior] = {}
    deviation: DeviationConfig = DeviationConfig()
    baselines: dict[str, BaselineEntry] = {}
