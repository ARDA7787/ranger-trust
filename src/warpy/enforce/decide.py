"""The tool gateway's decision pipeline (CONTRACTS §5): may this tool call proceed now?

``ToolDecider.decide`` runs the eleven checks in exactly the contract's order;
the first failure wins and becomes the deny reason:

     1 invalid_token        grant JWT signature, typ, aud, issuer, expiry
     2 stale_authority      the replica's freshness lease
     3 grant_inactive       the grant and every ancestor are usable (chain_problems)
     4 policy_unavailable   an active bundle for the tenant
     5 unknown_tool         the tool is in the bundle
     6 bad_arguments        arguments match the manifest; canonicalize; resource + recipient
     7 out_of_scope         the call fits the grant AND every ancestor
     8 purpose_mismatch     the purpose permits the tool and the recipient
     9 policy_denied / deployment_denied   standing policy for the subject and the deployment
    10 approval_required    high-risk calls need an unexpired approval of this exact operation
    11 evidence_unavailable the decision record could not be written durably

Every verdict, allow or deny, is written to the evidence log before anything is
dispatched. A failed write is ``evidence_unavailable`` and is never dispatched.

In observe mode the same pipeline runs and the verdict is recorded with
``enforced=false``; observe records the result without dispatching the operation.

The data boundary (``warpy.enforce.data``) reuses ``Denied``, ``subject_identity``,
``policy_context`` and ``ask_policy`` from here.
"""

import json
import math
import re
import time
from dataclasses import dataclass, field

from pydantic import ValidationError

from warpy.core import ids
from warpy.core.bundle import TOOLS_SERVICE, AccessRequest, PolicyBundle, ToolManifest
from warpy.core.canonical import canonical_json, digest
from warpy.core.claims import CONTROL_ISSUER, GATEWAY_AUDIENCE, GrantClaims
from warpy.core.evidence import AuthorityCheckpoint, DecisionRecord
from warpy.core.scope import call_problems, matches
from warpy.core.state import AuthorityState, GrantState
from warpy.core.tokens import TYP_GRANT, TokenError, unverified_claims
from warpy.enforce.evidence_log import EvidenceLog, EvidenceWriteError
from warpy.enforce.replica import Replica
from warpy.ranger.pdp import RangerPdpClient

_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


class Denied(Exception):
    """A pipeline check failed. ``reason`` is a stable reason code (CONTRACTS §8)."""

    def __init__(self, reason: str, detail: str, op_hash: str | None = None) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.op_hash = op_hash


@dataclass
class ToolDecision:
    """The verdict, plus everything the gateway needs to dispatch an allowed call."""

    operation_id: str
    server: str
    tool_name: str
    enforced: bool
    tenant: str = "unknown"
    verdict: str = "deny"
    reason: str = ""
    detail: str = ""
    dispatch: bool = False  # True only for an enforced allow
    op_hash: str | None = None  # only for high-risk tools
    grant: GrantClaims | None = None
    grant_chain: list[str] = field(default_factory=list)
    chain_expires_at: float = 0.0
    tool: ToolManifest | None = None
    args: dict = field(default_factory=dict)  # canonical arguments
    resource: str | None = None
    recipient: str | None = None
    request_digest: str | None = None
    policy_version: str | None = None
    policy_ids: list[str] = field(default_factory=list)
    authority: AuthorityCheckpoint | None = None
    record: DecisionRecord | None = None

    @property
    def full_name(self) -> str:
        return f"{self.server}/{self.tool_name}"


class ToolDecider:
    """Decides tool calls for one gateway boundary."""

    def __init__(self, boundary_id: str, replica: Replica, engine: RangerPdpClient, log: EvidenceLog, grant_jwks, mode: str = "enforce") -> None:
        self.boundary_id = boundary_id
        self.replica = replica
        self.engine = engine
        self.log = log
        self.grant_jwks = grant_jwks  # JwksCache (or StaticJwks) for control's issuer keys
        self.mode = mode

    def decide(self, token: str | None, server: str, tool_name: str, arguments: object, operation_id: str | None = None) -> ToolDecision:
        started = time.perf_counter()
        decision = ToolDecision(
            operation_id=operation_id or ids.new_id(ids.OPERATION),
            server=server,
            tool_name=tool_name,
            enforced=self.mode == "enforce",
        )
        chain: list[GrantState] = []
        try:
            decision.grant = self._authenticate(token, decision)  # 1
            decision.tenant = decision.grant.tenant
            self.replica.ensure_known(decision.grant.grant_id)  # a just-issued grant may not have streamed in yet
            with self.replica.locked() as state:
                decision.authority = self.replica.checkpoint()
                if not decision.authority.fresh:  # 2
                    raise Denied("stale_authority", "authority replica lease has expired")
                chain = self._check_chain(state, decision)  # 3
                bundle = state.bundles.get(decision.tenant)  # 4
                if bundle is None:
                    raise Denied("policy_unavailable", f"no active policy bundle for tenant {decision.tenant!r}")
                decision.policy_version = bundle.version
                decision.tool = bundle.tools.get(decision.full_name)  # 5
                if decision.tool is None:
                    raise Denied("unknown_tool", f"tool {decision.full_name!r} is not in the active bundle")
                self._canonicalize(decision, arguments)  # 6
                self._check_scope(chain, decision)  # 7
                self._check_purpose(bundle, chain[0], decision)  # 8
                requests = self._policy_requests(state, chain, decision)
            decision.policy_ids = ask_policy(self.engine, bundle, requests)  # 9
            with self.replica.locked() as state:
                # The PDP call can take long enough for authority to change.
                require_fresh_authority(self.replica)
                chain = self._check_chain(state, decision)
                current_bundle = state.bundles.get(decision.tenant)
                if current_bundle is None or current_bundle.version != bundle.version:
                    raise Denied("policy_unavailable", "the active policy bundle changed during authorization")
                if self._policy_requests(state, chain, decision) != requests:
                    raise Denied("stale_authority", "standing policy inputs changed during authorization")
                decision.authority = self.replica.checkpoint()
                if decision.tool.risk == "high":  # 10
                    self._check_approval(state, decision)
            decision.verdict, decision.reason = "allow", "allowed"
        except Denied as denied:
            decision.verdict, decision.reason, decision.detail = "deny", denied.reason, denied.detail
            decision.op_hash = denied.op_hash or decision.op_hash
        latency_ms = (time.perf_counter() - started) * 1000
        try:  # 11
            decision.record = self.log.write(self._record(decision, chain, latency_ms))
        except EvidenceWriteError as exc:
            decision.verdict, decision.reason, decision.detail = "deny", "evidence_unavailable", str(exc)
            decision.dispatch = False
            return decision
        decision.dispatch = decision.enforced and decision.verdict == "allow"
        return decision

    def check_before_dispatch(self, decision: ToolDecision) -> None:
        """Tie the persisted allow to the authority still present at dispatch."""
        if not decision.dispatch or decision.record is None or decision.authority is None:
            raise Denied("evidence_unavailable", "the tool call has no persisted allow")
        with self.replica.locked() as state:
            require_fresh_authority(self.replica, decision.authority)
            if decision.chain_expires_at <= time.time():
                raise Denied("grant_inactive", "the grant chain or credential expired before dispatch")
            if decision.tool.risk == "high":
                self._check_approval(state, decision)

    # ----- the steps -----------------------------------------------------------

    def _authenticate(self, token: str | None, decision: ToolDecision) -> GrantClaims:
        if not token:
            raise Denied("invalid_token", "missing bearer token")
        try:
            claims = self.grant_jwks.verify(token, typ=TYP_GRANT, audience=GATEWAY_AUDIENCE, issuer=CONTROL_ISSUER)
            return GrantClaims.model_validate(claims)
        except (TokenError, ValidationError) as exc:
            decision.tenant = _claimed_tenant(token)
            raise Denied("invalid_token", f"grant token rejected: {exc}") from exc

    def _check_chain(self, state: AuthorityState, decision: ToolDecision) -> list[GrantState]:
        grant = decision.grant
        if grant.exp <= time.time():
            raise Denied("invalid_token", "the grant credential expired")
        problems = state.chain_problems(grant.grant_id)
        if problems:
            raise Denied("grant_inactive", "; ".join(problems))
        chain = state.grant_chain(grant.grant_id)
        presented = chain[0]
        if (presented.tenant, presented.deployment_id, presented.run_id) != (grant.tenant, grant.act.sub, grant.act.run):
            raise Denied("grant_inactive", "token tenant, deployment or run does not match the grant")
        decision.grant_chain = [g.grant_id for g in chain]
        decision.chain_expires_at = min([g.expires_at for g in chain] + [float(grant.exp)])
        return chain

    def _canonicalize(self, decision: ToolDecision, arguments: object) -> None:
        decision.args, decision.resource, decision.recipient = canonicalize_arguments(decision.tool, arguments)
        decision.request_digest = digest(
            {"tool": decision.full_name, "args": decision.args, "resource": decision.resource, "recipient": decision.recipient}
        )

    def _check_scope(self, chain: list[GrantState], decision: ToolDecision) -> None:
        for grant in chain:
            problems = call_problems(grant.scope, decision.full_name, decision.resource, decision.recipient)
            if problems:
                where = "" if grant is chain[0] else f" (ancestor grant {grant.grant_id})"
                raise Denied("out_of_scope", problems[0] + where)

    def _check_purpose(self, bundle: PolicyBundle, grant: GrantState, decision: ToolDecision) -> None:
        purpose = bundle.purposes.get(grant.purpose)
        if purpose is None or purpose.version != grant.purpose_version or purpose.status != "active":
            raise Denied("purpose_mismatch", f"purpose {grant.purpose}@{grant.purpose_version} is not active in the bundle")
        if not any(matches(p, decision.full_name) for p in purpose.tools):
            raise Denied("purpose_mismatch", f"purpose {grant.purpose!r} does not permit tool {decision.full_name!r}")
        if decision.recipient is not None and not any(matches(p, decision.recipient) for p in purpose.destinations):
            raise Denied("purpose_mismatch", f"purpose {grant.purpose!r} does not permit recipient {decision.recipient!r}")

    def _policy_requests(self, state: AuthorityState, chain: list[GrantState], decision: ToolDecision) -> list[AccessRequest]:
        user, groups = subject_identity(state, chain[-1])
        resource = {"tenant": decision.tenant, "server": decision.server, "tool": decision.tool_name}
        context = policy_context(chain[0], decision.recipient)
        return [
            AccessRequest(service=TOOLS_SERVICE, user=user, groups=groups, resource=resource, access="invoke", context=context),
            AccessRequest(
                service=TOOLS_SERVICE, user=chain[0].deployment_id, groups=["deployments"], resource=resource, access="invoke", context=context
            ),
        ]

    def _check_approval(self, state: AuthorityState, decision: ToolDecision) -> None:
        decision.op_hash = digest(
            {"tenant": decision.tenant, "grant_id": decision.grant.grant_id, "tool": decision.full_name, "args": decision.args}
        )
        approval = state.approvals.get(decision.op_hash)
        if approval is None or approval.tenant != decision.tenant or approval.expires_at <= time.time():
            raise Denied("approval_required", f"{decision.full_name} is high risk and needs an approval of this exact operation", decision.op_hash)

    def _record(self, decision: ToolDecision, chain: list[GrantState], latency_ms: float) -> DecisionRecord:
        grant = decision.grant
        root = chain[-1] if chain else None
        restrictions = {k: v for k, v in {"resource": decision.resource, "recipient": decision.recipient}.items() if v is not None}
        return DecisionRecord(
            record_id=ids.new_id(ids.RECORD),
            tenant=decision.tenant,
            boundary="gateway",
            boundary_id=self.boundary_id,
            operation_id=decision.operation_id,
            workflow_id=grant.root_grant_id if grant else None,
            verdict=decision.verdict,
            enforced=decision.enforced,
            reason=decision.reason,
            detail=decision.detail,
            restrictions=restrictions,
            grant_id=grant.grant_id if grant else None,
            grant_chain=decision.grant_chain,
            subject=root.subject if root else (grant.sub if grant else None),
            deployment_id=grant.act.sub if grant else None,
            run_id=grant.act.run if grant else None,
            mandate_id=grant.mandate_id if grant else None,
            purpose=grant.purpose if grant else None,
            purpose_version=grant.purpose_version if grant else None,
            action=decision.full_name,
            resource=decision.resource,
            recipient=decision.recipient,
            request_digest=decision.request_digest,
            policy_version=decision.policy_version,
            policy_ids=decision.policy_ids,
            authority=decision.authority or self.replica.checkpoint(),
            coverage="enforced" if decision.enforced else "observable",
            decided_at=time.time(),
            latency_ms=round(latency_ms, 3),
        )


# ----- helpers shared with the data boundary -----------------------------------------


def canonicalize_arguments(tool: ToolManifest, arguments: object) -> tuple[dict, str | None, str | None]:
    """Validate ``arguments`` against the manifest and return (canonical args, resource, recipient).

    Rules: required arguments present, no unknown names, types string / integer /
    number / boolean (a bool is NOT an integer or number). The canonical form is
    the RFC 8785 form, so ``1.0`` and ``1`` are the same argument.
    """
    if not isinstance(arguments, dict):
        raise Denied("bad_arguments", "arguments must be a JSON object")
    declared = {arg.name: arg for arg in tool.args}
    unknown = sorted(set(arguments) - set(declared))
    if unknown:
        raise Denied("bad_arguments", f"unknown argument(s): {', '.join(unknown)}")
    for arg in tool.args:
        if arg.name not in arguments:
            if arg.required:
                raise Denied("bad_arguments", f"missing required argument {arg.name!r}")
            continue
        if not _has_type(arguments[arg.name], arg.type):
            raise Denied("bad_arguments", f"argument {arg.name!r} must be of type {arg.type}")
    try:
        canonical = json.loads(canonical_json(arguments))
    except Exception as exc:  # e.g. numbers RFC 8785 cannot represent
        raise Denied("bad_arguments", f"arguments cannot be canonicalized: {exc}") from exc
    resource = _fill_template(tool.resource, canonical) if tool.resource else None
    recipient = tool.default_recipient
    if tool.recipient_arg and tool.recipient_arg in canonical:
        recipient = canonical[tool.recipient_arg]
        if not isinstance(recipient, str):
            raise Denied("bad_arguments", f"recipient argument {tool.recipient_arg!r} must be a string")
    return canonical, resource, recipient


def subject_identity(state: AuthorityState, root: GrantState) -> tuple[str, list[str]]:
    """The policy ``user`` and ``groups`` for the root grant's subject.

    A person: their principal ID and groups. A mandate: the mandate ID and its department.
    """
    if root.mandate_id is not None:
        mandate = state.mandates.get(root.mandate_id)
        if mandate is None:
            raise Denied("policy_denied", f"mandate {root.mandate_id} is unknown")
        return mandate.mandate_id, [mandate.department]
    principal = state.principals.get(root.subject)
    if principal is None:
        raise Denied("policy_denied", f"subject {root.subject} is unknown")
    return principal.principal_id, list(principal.groups)


def policy_context(grant: GrantState, recipient: str | None) -> dict[str, str]:
    """Request context for standing policy conditions. A missing recipient is left out (fails closed)."""
    context = {"purpose": grant.purpose, "purpose_version": str(grant.purpose_version), "deployment": grant.deployment_id}
    if recipient is not None:
        context["recipient"] = recipient
    return context


def require_fresh_authority(replica: Replica, checked: AuthorityCheckpoint | None = None) -> None:
    """Reject a stale lease or an authority change after the final decision check."""
    current = replica.checkpoint()
    if not current.fresh:
        raise Denied("stale_authority", "authority replica lease has expired")
    if checked is not None and current.seq != checked.seq:
        raise Denied("stale_authority", "authority changed before execution, retry the operation")


def ask_policy(engine: RangerPdpClient, bundle: PolicyBundle, requests: list[AccessRequest]) -> list[str]:
    """Ask the engine about [subject request, deployment request]; both must allow.

    Returns the matching policy IDs. Any engine error is a deny.
    """
    try:
        subject, deployment = engine.authorize(bundle, requests)
    except Exception as exc:
        raise Denied("policy_denied", f"policy engine error: {exc}") from exc
    if not subject.allowed:
        raise Denied("policy_denied", subject.reason)
    if not deployment.allowed:
        raise Denied("deployment_denied", deployment.reason)
    return [r.policy_id for r in (subject, deployment) if r.policy_id]


def _has_type(value: object, type_: str) -> bool:
    if type_ == "string":
        return isinstance(value, str)
    if type_ == "boolean":
        return isinstance(value, bool)
    if isinstance(value, bool):  # bool is a subclass of int in Python; never accept it as a number
        return False
    if type_ == "integer":
        return isinstance(value, int)
    if type_ == "number":
        return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))
    return False


def _fill_template(template: str, args: dict) -> str:
    def replace(match: re.Match) -> str:
        name = match.group(1)
        if name not in args:
            raise Denied("bad_arguments", f"resource needs argument {name!r}")
        value = args[name]
        return value if isinstance(value, str) else canonical_json(value).decode()

    return _PLACEHOLDER.sub(replace, template)


def _claimed_tenant(token: str) -> str:
    """The tenant an unverifiable token CLAIMS, for sightings only. Never trusted for decisions."""
    try:
        tenant = unverified_claims(token).get("tenant")
    except TokenError:
        return "unknown"
    return tenant if isinstance(tenant, str) and 0 < len(tenant) <= 64 else "unknown"
