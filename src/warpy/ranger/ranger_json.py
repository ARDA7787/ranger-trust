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
rule and a deployment rule both on claims/get_claim) therefore become ONE Ranger
policy with one policy item per rule. Items are evaluated independently, so the
result is the same as evaluating the rules separately, which is what
``warpy.core.bundle.evaluate`` does.

Every policy carries the labels "warpy", "warpy-tenant-<tenant>" and
"warpy-version-<version>", and the version in its description, so `warpy apply`
can find its own policies and boundaries can prove which version is active.
"""

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, Policy, PolicyBundle

WARPY_LABEL = "warpy"

# Bundle condition key (= request context key) -> Ranger policy-condition name in the service defs.
CONDITION_NAMES = {
    "purpose": "purposes",
    "deployment": "deployments",
    "recipient": "recipients",
    "target_deployment": "target_deployment",
}

# warpy mask -> Ranger data-mask type (Trino service definition).
MASK_TYPES = {"redact": "MASK", "partial": "MASK_SHOW_LAST_4", "null": "MASK_NULL"}

# Ranger policyType values.
ACCESS_POLICY, DATA_MASK_POLICY, ROW_FILTER_POLICY = 0, 1, 2


def tenant_label(tenant: str) -> str:
    return f"warpy-tenant-{tenant}"


def version_label(version: str) -> str:
    return f"warpy-version-{version}"


def purpose_group(purpose: str) -> str:
    """Trino candidate: a read principal is put in this group for the purpose it reads under."""
    return f"warpy-purpose-{purpose}"


def _resources(resources: dict[str, list[str]]) -> dict:
    return {key: {"values": list(values), "isExcludes": False, "isRecursive": False} for key, values in resources.items()}


def _item(users: list[str], groups: list[str], accesses: list[str], conditions: dict[str, list[str]]) -> dict:
    return {
        # Ranger's "any user" macro; warpy writes "*" for it.
        "users": ["{USER}" if user == "*" else user for user in users],
        "groups": list(groups),
        "roles": [],
        "accesses": [{"type": access, "isAllowed": True} for access in accesses],
        "conditions": [{"type": CONDITION_NAMES[key], "values": list(values)} for key, values in conditions.items()],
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
    groups: dict[str, list[Policy]] = {}
    for policy in bundle.policies:
        if policy.service == service:
            signature = repr(sorted((k, sorted(v)) for k, v in policy.resources.items()))
            groups.setdefault(signature, []).append(policy)
    result = []
    for members in groups.values():
        ids = [p.id for p in members]
        ranger_policy = _base(
            service,
            f"warpy.{bundle.tenant}." + "+".join(ids),
            bundle,
            ", ".join(ids),
            ACCESS_POLICY,
            members[0].resources,
        )
        ranger_policy["policyItems"] = [
            _item(p.users, p.groups, p.access, p.conditions) for p in members if p.effect == "allow"
        ]
        ranger_policy["denyPolicyItems"] = [
            _item(p.users, p.groups, p.access, p.conditions) for p in members if p.effect == "deny"
        ]
        result.append(ranger_policy)
    return result


def _trino_policies(bundle: PolicyBundle, service: str, catalog: str, schema: str, binding_table: str) -> list[dict]:
    tenant = bundle.tenant
    policies = []
    for name, dataset in bundle.datasets.items():
        table = {"catalog": [catalog], "schema": [schema], "table": [dataset.table]}
        # Row scope comes from the per-read binding, not from standing policy: a principal
        # without a binding row sees nothing (fail closed). Applies to everyone ("public").
        row_filter = _base(service, f"warpy.{tenant}.rows.{name}", bundle, f"row scope of {name}", ROW_FILTER_POLICY, table)
        filter_expr = (
            f"{dataset.key_column} IN (SELECT resource_key FROM {binding_table} "
            f"WHERE read_principal = current_user AND dataset = '{name}')"
        )
        row_filter["rowFilterPolicyItems"] = [
            {
                "users": [],
                "groups": ["public"],
                "roles": [],
                "accesses": [{"type": "select", "isAllowed": True}],
                "rowFilterInfo": {"filterExpr": filter_expr},
            }
        ]
        policies.append(row_filter)

        for column in dataset.columns:
            items = [
                {
                    "users": [],
                    "groups": [purpose_group(purpose_name)],
                    "roles": [],
                    "accesses": [{"type": "select", "isAllowed": True}],
                    "dataMaskInfo": {"dataMaskType": MASK_TYPES[purpose.masks[name][column]]},
                }
                for purpose_name, purpose in bundle.purposes.items()
                if column in purpose.masks.get(name, {})
            ]
            if items:
                mask = _base(
                    service,
                    f"warpy.{tenant}.mask.{name}.{column}",
                    bundle,
                    f"masks on {name}.{column}",
                    DATA_MASK_POLICY,
                    {**table, "column": [column]},
                )
                mask["dataMaskPolicyItems"] = items
                policies.append(mask)

        denied_for = [p for p, purpose in bundle.purposes.items() if name in purpose.denied_datasets]
        if denied_for:
            deny = _base(
                service,
                f"warpy.{tenant}.deny.{name}",
                bundle,
                f"purposes that may not read {name}",
                ACCESS_POLICY,
                {**table, "column": ["*"]},
            )
            deny["policyItems"] = []
            deny["denyPolicyItems"] = [
                {
                    "users": [],
                    "groups": [purpose_group(p) for p in denied_for],
                    "roles": [],
                    "accesses": [{"type": "select", "isAllowed": True}],
                    "conditions": [],
                    "delegateAdmin": False,
                }
            ]
            policies.append(deny)
    return policies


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
