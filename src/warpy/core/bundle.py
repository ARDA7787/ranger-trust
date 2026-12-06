"""The compiled policy bundle and Ranger-style policy evaluation.

``governance.yaml`` (written by people) is compiled by ``warpy.ranger.compiler``
into a PolicyBundle (read by machines). warpy-control publishes the active bundle
to every boundary through the change stream; each boundary acknowledges the
version it activated.

The bundle holds:
    purposes   what each purpose permits (tools, destinations, data masks)
    tools      connector manifests: argument schema, resource/recipient extraction, data reads
    datasets   protected tables and their row key
    policies   standing policy in Ranger's model (allow/deny, users/groups, resources, conditions)
    mandates   sponsor-approved standing authority for unattended work

``evaluate()`` implements the subset of Ranger semantics warpy relies on, so the
local engine and Ranger's PDP give the same answers on the shared fixtures:
an explicit deny wins, then any allow, otherwise deny.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict

from warpy.core.canonical import digest
from warpy.core.scope import Scope, matches

# Ranger service names.
TOOLS_SERVICE = "agent-tools"  # resources: tenant > server > tool; access: invoke, delegate
DATA_SERVICE = "agent-data"  # resources: tenant > dataset; access: select

MaskType = Literal["redact", "partial", "null"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolArg(_Model):
    name: str
    type: Literal["string", "integer", "number", "boolean"] = "string"
    required: bool = True


class ReadMapping(_Model):
    """A protected read a tool is allowed to make: one dataset, some fields, keyed by an argument."""

    dataset: str
    key_arg: str  # the tool argument holding the row key, e.g. "case_id"
    fields: list[str]


class ToolManifest(_Model):
    """Connector manifest for one tool (the gateway and data service both read it)."""

    server: str  # e.g. "claims"
    name: str  # e.g. "get_claim"
    description: str = ""
    args: list[ToolArg] = []
    resource: str | None = None  # template, e.g. "case:{case_id}"
    recipient_arg: str | None = None  # which argument names the destination
    default_recipient: str | None = "agent"  # destination when there is no recipient_arg
    risk: Literal["low", "high"] = "low"  # high = needs an approval bound to the exact operation
    reads: list[ReadMapping] = []
    audiences: list[str] = []  # services that accept this tool's operation credential, e.g. ["claims-mcp", "claims-data"]

    @property
    def full_name(self) -> str:
        return f"{self.server}/{self.name}"


class Dataset(_Model):
    name: str
    table: str
    key_column: str
    resource_type: str  # resource prefix, e.g. "case" -> "case:C-184"
    columns: list[str]


class PurposeDef(_Model):
    name: str
    version: int
    status: Literal["active", "retired"] = "active"
    description: str = ""
    trusted_issuers: list[str]  # who may bind this purpose ("warpy-mandates" for mandates)
    tools: list[str]  # tool patterns this purpose permits
    destinations: list[str]  # recipient patterns this purpose permits
    masks: dict[str, dict[str, MaskType]] = {}  # dataset -> column -> mask
    denied_datasets: list[str] = []


class Policy(_Model):
    """One standing policy, in Ranger's shape."""

    id: str
    name: str
    service: str  # TOOLS_SERVICE or DATA_SERVICE
    effect: Literal["allow", "deny"] = "allow"
    resources: dict[str, list[str]]  # e.g. {"tenant": ["acme"], "server": ["claims"], "tool": ["*"]}
    users: list[str] = []  # principal or deployment IDs; "*" = anyone
    groups: list[str] = []  # "public" = anyone
    access: list[str]  # e.g. ["invoke"] or ["select"]
    conditions: dict[str, list[str]] = {}  # context key -> allowed patterns, e.g. {"purpose": ["claim-review"]}


class MandateDef(_Model):
    id: str
    sponsor: str
    department: str
    purpose: str
    deployment: str
    scope: Scope
    review_date: str  # ISO date
    trigger: str = ""
    status: Literal["active", "suspended"] = "active"


class GrantDefaults(_Model):
    """Lifetimes and delegation caps applied when warpy-control issues grants."""

    ttl_seconds: int = 3600  # root grant lifetime from issuance (the task assertion only lives long enough to be exchanged)
    mandate_ttl_seconds: int = 900  # lifetime of a grant issued under a mandate
    max_depth: int = 2  # delegation levels allowed below a root grant
    max_children: int = 4  # active direct children per grant
    max_active_descendants: int = 10  # whole-tree cap ("total work")


class PolicyBundle(_Model):
    tenant: str
    version: str
    grant_defaults: GrantDefaults = GrantDefaults()
    purposes: dict[str, PurposeDef] = {}  # keyed by purpose name (current version)
    tools: dict[str, ToolManifest] = {}  # keyed by "server/tool"
    datasets: dict[str, Dataset] = {}
    policies: list[Policy] = []
    mandates: dict[str, MandateDef] = {}
    ranger_policy_versions: dict[str, int] = {}

    def content_digest(self) -> str:
        """Hash the policy content independently of the installed Ranger policy IDs."""
        return digest(self.model_dump(mode="json", exclude={"version", "ranger_policy_versions"}))


class AccessRequest(_Model):
    """One authorization question, shaped like a Ranger PDP request."""

    service: str
    user: str
    groups: list[str] = []
    resource: dict[str, str]
    access: str
    context: dict[str, str] = {}


class AccessResult(_Model):
    allowed: bool
    policy_id: str | None = None
    policy_version: int | None = None
    reason: str


def _policy_matches(policy: Policy, request: AccessRequest) -> bool:
    if policy.service != request.service or request.access not in policy.access:
        return False
    user_ok = "*" in policy.users or request.user in policy.users
    group_ok = "public" in policy.groups or bool(set(policy.groups) & set(request.groups))
    if not (user_ok or group_ok):
        return False
    for key, patterns in policy.resources.items():
        value = request.resource.get(key)
        if value is None or not any(matches(p, value) for p in patterns):
            return False
    for key, patterns in policy.conditions.items():
        # A missing context value never satisfies a condition (fail closed).
        value = request.context.get(key)
        if value is None or not any(matches(p, value) for p in patterns):
            return False
    return True


def evaluate(policies: list[Policy], request: AccessRequest) -> AccessResult:
    """Ranger semantics: explicit deny wins; otherwise any matching allow; otherwise deny."""
    matching = [p for p in policies if _policy_matches(p, request)]
    for policy in matching:
        if policy.effect == "deny":
            return AccessResult(allowed=False, policy_id=policy.id, reason=f"denied by policy {policy.name!r}")
    for policy in matching:
        return AccessResult(allowed=True, policy_id=policy.id, reason=f"allowed by policy {policy.name!r}")
    return AccessResult(allowed=False, reason="no policy allows this request")
