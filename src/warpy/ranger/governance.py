"""Pydantic models for ``governance.yaml``, the human-written policy source.

People write governance.yaml; ``warpy.ranger.compiler`` turns it into a
``PolicyBundle``. This module only describes and checks the YAML. The structure
is checked by Pydantic (unknown keys are errors, so typos never silently drop a
rule). Cross-references are checked by ``Governance.cross_reference_problems``:
every tool, dataset, purpose, column and argument a rule names must exist. All
problems are reported together, so an author can fix the whole file in one pass.
"""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from warpy.core.behavior_config import BehaviorConfig
from warpy.core.bundle import GrantDefaults, MaskType
from warpy.core.scope import Scope, matches

ArgType = Literal["string", "integer", "number", "boolean"]


class GovernanceError(ValueError):
    """governance.yaml is malformed or refers to things that do not exist."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("invalid governance:\n" + "\n".join(f"  - {p}" for p in problems))


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class GovDataset(_Strict):
    table: str
    key_column: str
    resource_type: str
    columns: list[str]


class GovRead(_Strict):
    dataset: str
    key_arg: str
    fields: list[str]


class GovTool(_Strict):
    description: str = ""
    args: dict[str, ArgType] = {}  # YAML order is kept: it becomes the manifest's argument order
    resource: str | None = None  # template such as "case:{case_id}"
    recipient_arg: str | None = None
    default_recipient: str | None = "agent"
    risk: Literal["low", "high"] = "low"
    reads: list[GovRead] = []


class GovConnector(_Strict):
    audiences: list[str] = []
    tools: dict[str, GovTool]


class GovPurpose(_Strict):
    version: int
    status: Literal["active", "retired"] = "active"
    description: str = ""
    trusted_issuers: list[str]
    tools: list[str]
    destinations: list[str]
    masks: dict[str, dict[str, MaskType]] = {}
    denied_datasets: list[str] = []


class _AccessRule(_Strict):
    """Shared fields of tool_access and data_access rules."""

    name: str
    effect: Literal["allow", "deny"] = "allow"
    users: list[str] = []  # person or mandate IDs
    deployments: list[str] = []
    groups: list[str] = []  # "public" = anyone
    purposes: list[str] = []  # empty = no purpose condition


class ToolRule(_AccessRule):
    tools: list[str]  # "server/tool", "server/*" or "*"


class DataRule(_AccessRule):
    datasets: list[str]


class DelegationRule(_Strict):
    from_deployment: str = Field(alias="from")
    to: list[str]


class GovMandate(_Strict):
    sponsor: str
    department: str
    purpose: str
    deployment: str
    scope: Scope
    review_date: str
    trigger: str = ""
    status: Literal["active", "suspended"] = "active"


class Governance(_Strict):
    tenant: str
    grant_defaults: GrantDefaults = GrantDefaults()
    datasets: dict[str, GovDataset] = {}
    connectors: dict[str, GovConnector] = {}
    purposes: dict[str, GovPurpose] = {}
    tool_access: list[ToolRule] = []
    data_access: list[DataRule] = []
    delegation: list[DelegationRule] = []
    mandates: dict[str, GovMandate] = {}
    behavior: BehaviorConfig | None = None

    def tool_names(self) -> list[str]:
        """Every tool as "server/tool", in YAML order."""
        return [f"{server}/{tool}" for server, conn in self.connectors.items() for tool in conn.tools]

    def cross_reference_problems(self) -> list[str]:
        """Everything that names something undefined. Empty list = consistent."""
        problems: list[str] = []
        problems += self._tool_problems()
        problems += self._purpose_problems()
        problems += self._rule_problems()
        problems += self._mandate_problems()
        problems += self._behavior_problems()
        return problems

    # --- the individual checks -------------------------------------------------

    def _tool_pattern_problem(self, where: str, pattern: str) -> str | None:
        """A tool pattern must name at least one defined tool, else it is almost certainly a typo."""
        if pattern != "*" and "/" not in pattern:
            return f"{where}: tool {pattern!r} must be written as 'server/tool'"
        if not any(matches(pattern, name) for name in self.tool_names()):
            return f"{where}: unknown tool {pattern!r}"
        return None

    def _tool_problems(self) -> list[str]:
        problems = []
        for server, conn in self.connectors.items():
            for name, tool in conn.tools.items():
                where = f"connectors.{server}.tools.{name}"
                placeholders = re.findall(r"{(\w+)}", tool.resource or "")
                for arg in placeholders:
                    if arg not in tool.args:
                        problems.append(f"{where}.resource: placeholder {{{arg}}} is not an argument")
                if tool.recipient_arg and tool.recipient_arg not in tool.args:
                    problems.append(f"{where}.recipient_arg: {tool.recipient_arg!r} is not an argument")
                for i, read in enumerate(tool.reads):
                    read_where = f"{where}.reads[{i}]"
                    dataset = self.datasets.get(read.dataset)
                    if dataset is None:
                        problems.append(f"{read_where}: unknown dataset {read.dataset!r}")
                        continue
                    if read.key_arg not in tool.args:
                        problems.append(f"{read_where}.key_arg: {read.key_arg!r} is not an argument")
                    for field in read.fields:
                        if field not in dataset.columns:
                            problems.append(f"{read_where}.fields: {field!r} is not a column of {read.dataset!r}")
        return problems

    def _purpose_problems(self) -> list[str]:
        problems = []
        for name, purpose in self.purposes.items():
            where = f"purposes.{name}"
            for pattern in purpose.tools:
                problem = self._tool_pattern_problem(f"{where}.tools", pattern)
                if problem:
                    problems.append(problem)
            for dataset_name, columns in purpose.masks.items():
                dataset = self.datasets.get(dataset_name)
                if dataset is None:
                    problems.append(f"{where}.masks: unknown dataset {dataset_name!r}")
                    continue
                for column in columns:
                    if column not in dataset.columns:
                        problems.append(f"{where}.masks.{dataset_name}: unknown column {column!r}")
            for dataset_name in purpose.denied_datasets:
                if dataset_name not in self.datasets:
                    problems.append(f"{where}.denied_datasets: unknown dataset {dataset_name!r}")
        return problems

    def _rule_problems(self) -> list[str]:
        problems = []
        seen: set[str] = set()
        rules: list[tuple[str, _AccessRule]] = [("tool_access", r) for r in self.tool_access]
        rules += [("data_access", r) for r in self.data_access]
        for section, rule in rules:
            where = f"{section}.{rule.name}"
            if rule.name in seen:
                problems.append(f"{where}: duplicate rule name")
            seen.add(rule.name)
            if not (rule.users or rule.deployments or rule.groups):
                problems.append(f"{where}: needs at least one of users, deployments or groups")
            for purpose in rule.purposes:
                if purpose not in self.purposes:
                    problems.append(f"{where}.purposes: unknown purpose {purpose!r}")
            if isinstance(rule, ToolRule):
                for pattern in rule.tools:
                    problem = self._tool_pattern_problem(f"{where}.tools", pattern)
                    if problem:
                        problems.append(problem)
            if isinstance(rule, DataRule):
                for dataset in rule.datasets:
                    if dataset != "*" and dataset not in self.datasets:
                        problems.append(f"{where}.datasets: unknown dataset {dataset!r}")
        for i, rule in enumerate(self.delegation):
            if not rule.to:
                problems.append(f"delegation[{i}]: 'to' must list at least one deployment")
        return problems

    def _mandate_problems(self) -> list[str]:
        problems = []
        for mandate_id, mandate in self.mandates.items():
            where = f"mandates.{mandate_id}"
            purpose = self.purposes.get(mandate.purpose)
            if purpose is None:
                problems.append(f"{where}.purpose: unknown purpose {mandate.purpose!r}")
                continue
            for pattern in mandate.scope.tools:
                problem = self._tool_pattern_problem(f"{where}.scope.tools", pattern)
                if problem:
                    problems.append(problem)
                elif not any(matches(allowed, pattern) for allowed in purpose.tools):
                    problems.append(f"{where}.scope.tools: {pattern!r} is not permitted by purpose {mandate.purpose!r}")
            for recipient in mandate.scope.recipients:
                if not any(matches(allowed, recipient) for allowed in purpose.destinations):
                    problems.append(
                        f"{where}.scope.recipients: {recipient!r} is not a destination of purpose {mandate.purpose!r}"
                    )
        return problems

    def _behavior_problems(self) -> list[str]:
        if self.behavior is None:
            return []
        problems = []
        references = (
            ("purposes", "purpose", self.behavior.purposes, self.purposes),
            ("tools", "tool", self.behavior.tools, set(self.tool_names())),
            ("mandates", "mandate", self.behavior.mandates, self.mandates),
        )
        for section, kind, overrides, catalog in references:
            for key in sorted(overrides):
                if key not in catalog:
                    problems.append(f"behavior.{section}.{key}: unknown {kind} {key!r}")
        for key in sorted(self.behavior.baselines):
            purpose, _, version = key.rpartition("@")
            where = f"behavior.baselines.{key}"
            if not purpose or not re.fullmatch(r"[1-9][0-9]*", version):
                problems.append(f"{where}: baseline key must be '<purpose>@<positive version>'")
            elif purpose not in self.purposes:
                problems.append(f"{where}: unknown purpose {purpose!r}")
        return problems


def parse_governance(data: dict) -> Governance:
    """Validate a loaded governance document; raise GovernanceError listing every problem."""
    if not isinstance(data, dict):
        raise GovernanceError(["the document must be a mapping (tenant, datasets, connectors, ...)"])
    try:
        governance = Governance.model_validate(data)
    except ValidationError as error:
        raise GovernanceError(
            [f"{'.'.join(str(part) for part in e['loc']) or '<root>'}: {e['msg']}" for e in error.errors()]
        ) from error
    problems = governance.cross_reference_problems()
    if problems:
        raise GovernanceError(problems)
    return governance
