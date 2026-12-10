"""Compile governance.yaml into a PolicyBundle, and explain what changed.

    load_governance(path)           read and validate the YAML (returns a plain dict)
    compile_bundle(gov)             -> PolicyBundle: what warpy-control publishes to boundaries
    compile_ranger_policies(bundle) -> Ranger Admin policy JSON (see warpy.ranger.ranger_json)
    diff_bundles(old, new)          -> readable plan lines for `warpy plan`

Bundle policies are published to Apache Ranger. Policy IDs are derived from rule
names so the review and publication paths can correlate the same rule.
"""

from datetime import UTC, datetime
from pathlib import Path

import yaml

from warpy.core.behavior_config import BehaviorConfig
from warpy.core.bundle import (
    DATA_SERVICE,
    TOOLS_SERVICE,
    Dataset,
    MandateDef,
    Policy,
    PolicyBundle,
    PurposeDef,
    ReadMapping,
    ToolArg,
    ToolManifest,
)
from warpy.ranger.governance import Governance, GovernanceError, ToolRule, parse_governance
from warpy.ranger.ranger_json import compile_ranger_policies

__all__ = ["load_governance", "compile_bundle", "compile_ranger_policies", "diff_bundles", "GovernanceError"]


def load_governance(path: str | Path) -> dict:
    """Read governance.yaml and validate it; raises GovernanceError with every problem found."""
    try:
        data = yaml.safe_load(Path(path).read_text())
    except yaml.YAMLError as error:
        raise GovernanceError([f"{path}: not valid YAML: {error}"]) from error
    parse_governance(data)
    return data


def compile_bundle(gov: dict | Governance, version: str | None = None) -> PolicyBundle:
    """Compile a governance document into a PolicyBundle.

    Without ``version`` the label is "<UTC yyyymmdd.hhmmss>-<first 8 hex of the
    content digest>": sortable by time, and two bundles with the same content
    share the digest part, which makes drift easy to spot.
    """
    governance = gov if isinstance(gov, Governance) else parse_governance(gov)
    bundle = PolicyBundle(
        tenant=governance.tenant,
        version=version or "pending",
        grant_defaults=governance.grant_defaults,
        purposes=_purposes(governance),
        tools=_tools(governance),
        datasets=_datasets(governance),
        policies=_policies(governance),
        mandates=_mandates(governance),
        behavior=governance.behavior,
    )
    if version is None:
        stamp = datetime.now(UTC).strftime("%Y%m%d.%H%M%S")
        content_hex = bundle.content_digest().removeprefix("sha256:")
        bundle = bundle.model_copy(update={"version": f"{stamp}-{content_hex[:8]}"})
    return bundle


# --- catalog sections ----------------------------------------------------------


def _purposes(gov: Governance) -> dict[str, PurposeDef]:
    return {name: PurposeDef(name=name, **p.model_dump()) for name, p in gov.purposes.items()}


def _tools(gov: Governance) -> dict[str, ToolManifest]:
    tools = {}
    for server, connector in gov.connectors.items():
        for name, tool in connector.tools.items():
            manifest = ToolManifest(
                server=server,
                name=name,
                description=tool.description,
                args=[ToolArg(name=arg, type=arg_type) for arg, arg_type in tool.args.items()],
                resource=tool.resource,
                recipient_arg=tool.recipient_arg,
                default_recipient=tool.default_recipient,
                risk=tool.risk,
                reads=[ReadMapping(**read.model_dump()) for read in tool.reads],
                audiences=list(connector.audiences),
            )
            tools[manifest.full_name] = manifest
    return tools


def _datasets(gov: Governance) -> dict[str, Dataset]:
    return {name: Dataset(name=name, **d.model_dump()) for name, d in gov.datasets.items()}


def _mandates(gov: Governance) -> dict[str, MandateDef]:
    return {mandate_id: MandateDef(id=mandate_id, **m.model_dump()) for mandate_id, m in gov.mandates.items()}


# --- standing policy -----------------------------------------------------------


def _split_tool(pattern: str) -> tuple[str, str]:
    """"claims/get_claim" -> ("claims", "get_claim"); "*" -> ("*", "*")."""
    if pattern == "*":
        return "*", "*"
    server, tool = pattern.split("/", 1)
    return server, tool


def _tool_policies(tenant: str, rule: ToolRule) -> list[Policy]:
    """One rule may name tools on several servers; Ranger resources are per server, so split by server."""
    by_server: dict[str, list[str]] = {}
    for pattern in rule.tools:
        server, tool = _split_tool(pattern)
        by_server.setdefault(server, []).append(tool)
    policies = []
    for server, tools in by_server.items():
        suffix = "" if len(by_server) == 1 else f":{server}"
        policies.append(
            Policy(
                id=f"tools:{rule.name}{suffix}",
                name=f"{rule.name}{suffix}",
                service=TOOLS_SERVICE,
                effect=rule.effect,
                resources={"tenant": [tenant], "server": [server], "tool": tools},
                users=rule.users + rule.deployments,
                groups=rule.groups,
                access=["invoke"],
                conditions={"purpose": rule.purposes} if rule.purposes else {},
            )
        )
    return policies


def _policies(gov: Governance) -> list[Policy]:
    tenant = gov.tenant
    policies: list[Policy] = []
    for rule in gov.tool_access:
        policies += _tool_policies(tenant, rule)
    for rule in gov.data_access:
        policies.append(
            Policy(
                id=f"data:{rule.name}",
                name=rule.name,
                service=DATA_SERVICE,
                effect=rule.effect,
                resources={"tenant": [tenant], "dataset": rule.datasets},
                users=rule.users + rule.deployments,
                groups=rule.groups,
                access=["select"],
                conditions={"purpose": rule.purposes} if rule.purposes else {},
            )
        )
    for index, rule in enumerate(gov.delegation):
        # Usually one delegation rule per source deployment; the index keeps IDs unique if not.
        same_source_before = [r for r in gov.delegation[:index] if r.from_deployment == rule.from_deployment]
        suffix = f"-{len(same_source_before) + 1}" if same_source_before else ""
        name = f"{rule.from_deployment}-delegates{suffix}"
        policies.append(
            Policy(
                id=f"delegate:{name}",
                name=name,
                service=TOOLS_SERVICE,
                resources={"tenant": [tenant], "server": ["*"], "tool": ["*"]},
                users=[rule.from_deployment],
                access=["delegate"],
                conditions={"target_deployment": rule.to},
            )
        )
    return policies


# --- plan output ---------------------------------------------------------------


def _changes(label: str, old: object, new: object) -> list[str]:
    """Readable leaf-level differences between two JSON-like values, e.g. 'masks.claims.x redact -> partial'."""
    if isinstance(old, dict) and isinstance(new, dict):
        lines = []
        for key in list(old) + [k for k in new if k not in old]:
            child = f"{label}.{key}" if label else str(key)
            if key not in new:
                lines.append(f"{child} removed (was {old[key]!r})")
            elif key not in old:
                lines.append(f"{child} added {new[key]!r}")
            else:
                lines += _changes(child, old[key], new[key])
        return lines
    if old != new:
        return [f"{label} {_short(old)} -> {_short(new)}"]
    return []


def _short(value: object) -> str:
    return value if isinstance(value, str) else repr(value)


def _diff_section(kind: str, old: dict, new: dict, label=lambda key, item: key) -> list[str]:
    lines = []
    for key, item in new.items():
        if key not in old:
            lines.append(f"+ {kind} {label(key, item)}")
    for key, item in old.items():
        if key not in new:
            lines.append(f"- {kind} {label(key, item)}")
        elif item != new[key]:
            for change in _changes("", item, new[key]):
                lines.append(f"~ {kind} {key}: {change}")
    return lines


def diff_bundles(old: PolicyBundle | None, new: PolicyBundle) -> list[str]:
    """What applying ``new`` on top of ``old`` changes, one readable line per change.

    "+" added, "-" removed, "~" changed. An empty list means nothing changes
    (the version label alone is not a change).
    """
    old_dump = old.model_dump(mode="json") if old else {}
    new_dump = new.model_dump(mode="json")
    lines: list[str] = []
    if old and old.tenant != new.tenant:
        lines.append(f"~ tenant {old.tenant} -> {new.tenant}")
    lines += _changes_with_prefix("grant_defaults", old_dump.get("grant_defaults", {}), new_dump["grant_defaults"])
    lines += _diff_section(
        "purpose",
        old_dump.get("purposes", {}),
        new_dump["purposes"],
        label=lambda key, item: f"{key}@{item['version']}",
    )
    lines += _diff_section("tool", old_dump.get("tools", {}), new_dump["tools"])
    lines += _diff_section("dataset", old_dump.get("datasets", {}), new_dump["datasets"])
    lines += _diff_section(
        "policy",
        {p["id"]: p for p in old_dump.get("policies", [])},
        {p["id"]: p for p in new_dump["policies"]},
    )
    lines += _diff_section("mandate", old_dump.get("mandates", {}), new_dump["mandates"])
    lines += _behavior_changes(old.behavior if old else None, new.behavior)
    return lines


def _behavior_changes(old: BehaviorConfig | None, new: BehaviorConfig | None) -> list[str]:
    """Show which limits and escalation actions will change, even when a section is removed."""
    lines = []
    if old is None and new is not None:
        lines.append("+ behavior configuration")
    elif old is not None and new is None:
        lines.append("- behavior configuration (restores built-in defaults)")
    if old is not None or new is not None:
        old_values = (old or BehaviorConfig()).model_dump(mode="json", exclude_none=True)
        new_values = (new or BehaviorConfig()).model_dump(mode="json", exclude_none=True)
        lines.extend(f"~ {change}" for change in _changes("behavior", old_values, new_values))
    return lines


def _changes_with_prefix(kind: str, old: dict, new: dict) -> list[str]:
    if not old:
        return [f"+ {kind} {new}"] if new else []
    return [f"~ {kind}: {change}" for change in _changes("", old, new)]
