"""Turn a PolicyBundle into Apache Ranger Admin public-API v2 policy JSON.

Three outputs, keyed by Ranger service name:

    agent-tools  tool policies (invoke) and delegation policies (delegate)
    agent-data   standing data policies (select)
    trino        the Trino candidate data path (ADR 006): a row filter per dataset
                 and a data mask per masked column, plus deny policies for
                 datasets a purpose must never read

Why policies are merged by resource: Ranger rejects a second policy with exactly
the same resources in a service ("Another policy already exists for matching
resource"). Two bundle rules that cover the same tools (for example a group
rule and a deployment rule on identical resources) become one Ranger policy
with one item per rule. Context dimensions are Ranger resources so built-in
resource evaluation enforces them with no custom condition class.

Every policy carries the labels "warpy", "warpy-tenant-<tenant>" and
"warpy-version-<version>", and the version in its description, so `warpy apply`
can find its own policies and boundaries can prove which version is active.
"""

from collections import defaultdict
import re

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, Policy, PolicyBundle
from warpy.ranger.pdp import (
    CONTEXT_LEVELS,
    POLICY_PROBE_USER,
    PROBE_RESOURCES,
    RESOURCE_LEVELS,
    resource_pattern,
)

WARPY_LABEL = "warpy"

# Trino's stock string masks use a different redaction format from the claims policy.
MASKS = {
    "redact": {"dataMaskType": "CUSTOM", "valueExpr": "'***'"},
    "partial": {"dataMaskType": "CUSTOM", "valueExpr": "'***' || substr({col}, -4)"},
    "null": {"dataMaskType": "MASK_NULL"},
}

# Ranger policyType values.
ACCESS_POLICY, DATA_MASK_POLICY, ROW_FILTER_POLICY = 0, 1, 2


def tenant_label(tenant: str) -> str:
    return f"warpy-tenant-{tenant}"


def version_label(version: str) -> str:
    return f"warpy-version-{version}"


def _resources(resources: dict[str, list[str]]) -> dict:
    return {key: {"values": list(values), "isExcludes": False, "isRecursive": False} for key, values in resources.items()}


def _item(users: list[str], groups: list[str], accesses: list[str], *, expression: str | None = None) -> dict:
    return {
        # Ranger's "any user" macro; warpy writes "*" for it.
        "users": ["{USER}" if user == "*" else user for user in users],
        "groups": list(groups),
        "roles": [],
        "accesses": [{"type": access, "isAllowed": True} for access in accesses],
        "conditions": [{"type": "_expression", "values": [expression]}] if expression else [],
        "delegateAdmin": False,
    }


def _base(service: str, name: str, bundle: PolicyBundle, what: str, policy_type: int, resources: dict) -> dict:
    return {
        "service": service,
        "name": name,
        "description": f"warpy bundle {bundle.tenant} {bundle.version}: {what}",
        "isEnabled": True,
        "isAuditEnabled": True,
        "policyType": policy_type,
        "policyLabels": [WARPY_LABEL, tenant_label(bundle.tenant), version_label(bundle.version)],
        "resources": _resources(resources),
    }


def _access_policies(bundle: PolicyBundle, service: str) -> list[dict]:
    """Merge the bundle's policies for one service by identical resources (see module docstring)."""
    groups: dict[tuple, list[Policy]] = defaultdict(list)
    resource_sets = {}
    for policy in bundle.policies:
        if policy.service != service:
            continue
        resources = {}
        levels = RESOURCE_LEVELS[service]
        if policy.conditions.keys() - CONTEXT_LEVELS or policy.conditions.keys() - set(levels):
            raise ValueError(f"unknown Ranger context in {policy.id}")
        for level in levels:
            source = policy.conditions if level in CONTEXT_LEVELS else policy.resources
            patterns = source.get(level)
            if not patterns and level not in CONTEXT_LEVELS:
                raise ValueError(f"Ranger policy {policy.id} is missing {level}")
            resources[level] = [resource_pattern(level, value) for value in patterns] if patterns else ["*"]
        signature = tuple((key, tuple(sorted(set(values)))) for key, values in resources.items())
        resource_sets[signature] = resources
        groups[signature].append(policy)
    result = []
    for signature, members in groups.items():
        ids = [p.id for p in members]
        ranger_policy = _base(
            service,
            f"warpy.{bundle.tenant}." + "+".join(ids),
            bundle,
            ", ".join(ids),
            ACCESS_POLICY,
            resource_sets[signature],
        )
        ranger_policy["policyItems"] = [
            _item(p.users, p.groups, p.access) for p in members if p.effect == "allow"
        ]
        ranger_policy["denyPolicyItems"] = [
            _item(p.users, p.groups, p.access) for p in members if p.effect == "deny"
        ]
        result.append(ranger_policy)
    probe_resources = {
        **{level: ["*"] for level in RESOURCE_LEVELS[service]},
        "tenant": [resource_pattern("tenant", bundle.tenant)],
        **{level: [resource_pattern(level, value)] for level, value in PROBE_RESOURCES[service].items()},
    }
    probe = _base(service, f"warpy.{bundle.tenant}.probe", bundle, "loaded policy probe", ACCESS_POLICY, probe_resources)
    probe["policyItems"] = [_item([POLICY_PROBE_USER], [], ["probe"])]
    result.append(probe)
    return result


def _identifier(value: str) -> str:
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", value):
        raise ValueError(f"invalid native Trino identifier {value!r}")
    return value


def _read_identity(tenant: str, purpose: str | None = None) -> str:
    parts = ["warpy", tenant] + ([purpose] if purpose is not None else [])
    if any(not re.fullmatch(r"[a-zA-Z0-9_-]+", part) for part in parts):
        raise ValueError("Trino read identities require plain tenant and purpose names")
    prefix = ":".join(parts) + ":"
    return f"String(REQ.user).indexOf('{prefix}') == 0"


def _trino_policies(bundle: PolicyBundle, service: str, catalog: str, schema: str, binding_table: str) -> list[dict]:
    tenant = bundle.tenant
    _read_identity(tenant)
    if "ranger-probe" in bundle.purposes:
        raise ValueError("ranger-probe is reserved for verifying Trino policy activation")
    catalog, schema = _identifier(catalog), _identifier(schema)
    binding_catalog, binding_schema, binding_name = map(_identifier, binding_table.split("."))
    binding_table = ".".join((binding_catalog, binding_schema, binding_name))
    active_binding = "read_principal = current_user AND revoked_at IS NULL AND expires_at > current_timestamp"
    policies = []
    binding_resources = {"catalog": [binding_catalog], "schema": [binding_schema], "table": [binding_name]}
    for name, dataset in bundle.datasets.items():
        table = {"catalog": [catalog], "schema": [schema], "table": [_identifier(dataset.table)]}
        key_column = _identifier(dataset.key_column)
        dataset_name = _identifier(name)

        # A read identity can only see rows that the data boundary bound to it.
        row_filter = _base(service, f"warpy.{tenant}.rows.{name}", bundle, f"row scope of {name}", ROW_FILTER_POLICY, table)
        filter_expr = (
            f"{key_column} IN (SELECT resource_key FROM {binding_table} "
            f"WHERE {active_binding} AND tenant = '{tenant}' AND dataset = '{dataset_name}')"
        )
        row_filter["rowFilterPolicyItems"] = [{
            **_item([], ["public"], ["select"], expression=_read_identity(tenant)),
            "rowFilterInfo": {"filterExpr": filter_expr},
        }]
        policies.append(row_filter)

        select = _base(service, f"warpy.{tenant}.select.{name}", bundle, f"select from {name}", ACCESS_POLICY,
                       {**table, "column": list(map(_identifier, dataset.columns))})
        select["policyItems"] = [
            _item([], ["public"], ["select"], expression=_read_identity(tenant, purpose_name))
            for purpose_name, purpose in bundle.purposes.items()
            if purpose.status == "active" and name not in purpose.denied_datasets
        ]
        select["denyPolicyItems"] = [
            _item([], ["public"], ["select"], expression=_read_identity(tenant, purpose_name))
            for purpose_name, purpose in bundle.purposes.items()
            if name in purpose.denied_datasets
        ]
        policies.append(select)

        for column in dataset.columns:
            items = [
                {
                    **_item([], ["public"], ["select"], expression=_read_identity(tenant, purpose_name)),
                    "dataMaskInfo": MASKS[purpose.masks[name][column]],
                }
                for purpose_name, purpose in bundle.purposes.items()
                if column in purpose.masks.get(name, {})
            ]
            if items:
                mask = _base(
                    service, f"warpy.{tenant}.mask.{name}.{column}", bundle, f"mask for {name}.{column}",
                    DATA_MASK_POLICY, {**table, "column": [_identifier(column)]},
                )
                mask["dataMaskPolicyItems"] = items
                policies.append(mask)

    # Trino evaluates this policy when the row-filter subquery reads its binding.
    # Shared resources use stable policies across tenant deployments.
    shared_identity = "String(REQ.user).indexOf('warpy:') == 0"
    shared = [
        ("catalogs", ACCESS_POLICY, {"catalog": [catalog, binding_catalog]}, "policyItems",
         _item([], ["public"], ["use"], expression=shared_identity)),
        ("execute", ACCESS_POLICY, {"queryid": ["*"]}, "policyItems",
         _item([], ["public"], ["execute"], expression=shared_identity)),
        ("identity", ACCESS_POLICY, {"trinouser": ["{USER}"]}, "policyItems",
         _item([], ["public"], ["impersonate"], expression=shared_identity)),
        ("binding-select", ACCESS_POLICY, {**binding_resources, "column": [
            "read_principal", "tenant", "dataset", "resource_key", "revoked_at", "expires_at",
        ]}, "policyItems", _item([], ["public"], ["select"], expression=shared_identity)),
        ("binding-scope", ROW_FILTER_POLICY, binding_resources, "rowFilterPolicyItems",
         {**_item([], ["public"], ["select"], expression=shared_identity),
          "rowFilterInfo": {"filterExpr": active_binding}}),
    ]
    for name, policy_type, resources, kind, item in shared:
        policy = _base(service, f"warpy.shared.{name}", bundle, name, policy_type, resources)
        policy["policyLabels"] = [WARPY_LABEL]
        policy["description"] = "Warpy read sessions"
        policy[kind] = [item]
        policies.append(policy)
    marker = {"catalog": [catalog], "schema": [schema], "table": ["warpy_policy_probe"], "column": ["marker"]}
    expression = _read_identity(tenant, "ranger-probe")
    allow = _base(service, f"warpy.{tenant}.probe.select", bundle, "select policy marker", ACCESS_POLICY, marker)
    allow["policyItems"] = [_item([], ["public"], ["select"], expression=expression)]
    mask = _base(service, f"warpy.{tenant}.probe.mask", bundle, "loaded policy marker", DATA_MASK_POLICY, marker)
    safe_version = bundle.version.replace("'", "''")
    mask["dataMaskPolicyItems"] = [{
        **_item([], ["public"], ["select"], expression=expression),
        "dataMaskInfo": {"dataMaskType": "CUSTOM", "valueExpr": f"'{safe_version}'"},
    }]
    return policies + [allow, mask]


def compile_ranger_policies(
    bundle: PolicyBundle,
    trino_service: str = "trino",
    trino_catalog: str = "claims",
    trino_schema: str | None = None,
    binding_table: str = "warpy.public.read_bindings",
) -> dict[str, list[dict]]:
    """Ranger policy JSON per Ranger service. The Trino schema defaults to the tenant (one schema per tenant)."""
    return {
        TOOLS_SERVICE: _access_policies(bundle, TOOLS_SERVICE),
        DATA_SERVICE: _access_policies(bundle, DATA_SERVICE),
        trino_service: _trino_policies(bundle, trino_service, trino_catalog, trino_schema or bundle.tenant, binding_table),
    }
