"""The data boundary's decision pipeline (CONTRACTS §6) and the SQL it allows.

An allowed tool call does NOT mean its reads are allowed. Every protected read
is decided again here, under the exact grant in the operation credential (never
"some other active grant of the same person"):

    1 invalid_credential   operation credential: signature, typ, aud, expiry, issued by a gateway
    2 stale_authority      the replica's freshness lease
    3 grant_inactive       chain_problems(op.grant_id): this grant and its ancestors only
    4 policy_unavailable   an active bundle for the tenant
    5 read_mismatch        the read is what the approved tool call implies (dataset, key, fields, destination)
    6 dataset_denied       the purpose does not deny this dataset
    7 out_of_scope         "<resource_type>:<key>" fits the grant and every ancestor
    8 policy_denied / deployment_denied   standing data policy for the subject and the deployment
    9 evidence_unavailable the read decision could not be written durably

On allow the decision carries ``restrictions`` (rows, columns, masks), and
``build_select`` turns them into parameterized SQL that applies the row filter
and the masks IN the query, so unmasked values never leave the database.
"""

import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

import jwt
from pydantic import BaseModel, ConfigDict

from warpy.core import ids
from warpy.core.bundle import DATA_SERVICE, AccessRequest, Dataset, PolicyBundle
from warpy.core.canonical import digest
from warpy.core.claims import OperationClaims
from warpy.core.evidence import AuthorityCheckpoint, DecisionRecord
from warpy.core.scope import call_problems
from warpy.core.state import AuthorityState, GrantState
from warpy.core.tokens import TokenError
from warpy.enforce.credentials import verify_operation_credential
from warpy.enforce.decide import Denied, ask_policy, policy_context, require_fresh_authority, subject_identity
from warpy.enforce.evidence_log import EvidenceLog, EvidenceWriteError
from warpy.enforce.replica import Replica
from warpy.ranger.pdp import RangerPdpClient

_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]*$")


class ReadRequest(BaseModel):
    """Body of ``POST /v1/read``."""

    model_config = ConfigDict(extra="forbid")

    dataset: str
    key: str
    fields: list[str]
    destination: str


@dataclass
class ReadDecision:
    read_operation_id: str
    verdict: str = "deny"
    reason: str = ""
    detail: str = ""
    tenant: str = "unknown"
    parent_operation_id: str | None = None
    op: OperationClaims | None = None
    dataset: Dataset | None = None
    restrictions: dict = field(default_factory=dict)  # {"rows": [...], "columns": [...], "masks": {...}}
    record: DecisionRecord | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"


class ReadDecider:
    """Decides protected reads for one data boundary (e.g. ``claims-data-1``)."""

    def __init__(self, boundary_id: str, replica: Replica, engine: RangerPdpClient, log: EvidenceLog, boundary_jwks,
                 audience: str = "claims-data", gateway_ids: Sequence[str] = ("gateway-1",)) -> None:
        self.boundary_id = boundary_id
        self.replica = replica
        self.engine = engine
        self.log = log
        self.boundary_jwks = boundary_jwks  # JwksCache for control's GET /v1/boundaries/jwks
        self.audience = audience
        self.gateway_ids = frozenset(gateway_ids)

    def decide(self, credential: str | None, request: ReadRequest) -> ReadDecision:
        started = time.perf_counter()
        decision = ReadDecision(read_operation_id=ids.new_id(ids.OPERATION))
        chain: list[GrantState] = []
        authority: AuthorityCheckpoint | None = None
        policy_version, policy_ids = None, []
        try:
            op = self._verify(credential)  # 1
            decision.op, decision.tenant, decision.parent_operation_id = op, op.tenant, op.operation_id
            self.replica.ensure_known(op.grant_id)  # a just-issued grant may not have streamed in yet
            with self.replica.locked() as state:
                authority = self.replica.checkpoint()
                if not authority.fresh:  # 2
                    raise Denied("stale_authority", "authority replica lease has expired")
                chain = self._check_chain(state, op)  # 3
                bundle = state.bundles.get(op.tenant)  # 4
                if bundle is None:
                    raise Denied("policy_unavailable", f"no active policy bundle for tenant {op.tenant!r}")
                policy_version = bundle.version
                if op.policy_version != policy_version:
                    raise Denied("policy_unavailable", "the operation credential requires a different policy bundle")
                decision.dataset = self._check_read_matches(bundle, op, request)  # 5
                purpose = bundle.purposes.get(op.purpose)  # 6
                if purpose is None or purpose.version != op.purpose_version or request.dataset in purpose.denied_datasets:
                    raise Denied("dataset_denied", f"purpose {op.purpose}@{op.purpose_version} does not allow dataset {request.dataset!r}")
                resource = f"{decision.dataset.resource_type}:{request.key}"
                self._check_scope(chain, op, resource, request.destination)  # 7
                requests = self._policy_requests(state, chain, op, request)
            policy_ids = ask_policy(self.engine, bundle, requests)  # 8
            with self.replica.locked() as state:
                require_fresh_authority(self.replica)
                chain = self._check_chain(state, op)
                current_bundle = state.bundles.get(op.tenant)
                if current_bundle is None or current_bundle.version != bundle.version:
                    raise Denied("policy_unavailable", "the active policy bundle changed during authorization")
                if self._policy_requests(state, chain, op, request) != requests:
                    raise Denied("stale_authority", "standing policy inputs changed during authorization")
                authority = self.replica.checkpoint()
            masks = purpose.masks.get(request.dataset, {})
            decision.restrictions = {
                "rows": [resource],
                "columns": list(request.fields),
                "masks": {column: masks[column] for column in request.fields if column in masks},
            }
            decision.verdict, decision.reason = "allow", "allowed"
        except Denied as denied:
            decision.verdict, decision.reason, decision.detail = "deny", denied.reason, denied.detail
        record = self._record(decision, request, chain, authority, policy_version, policy_ids, started)
        try:  # 9
            decision.record = self.log.write(record)
        except EvidenceWriteError as exc:
            decision.verdict, decision.reason, decision.detail = "deny", "evidence_unavailable", str(exc)
            decision.restrictions = {}
        return decision

    def check_before_read(self, decision: ReadDecision) -> None:
        """Tie the persisted allow to the authority still present before the query."""
        if not decision.allowed or decision.record is None or decision.record.authority is None or decision.op is None:
            raise Denied("evidence_unavailable", "the read has no persisted allow")
        with self.replica.locked() as state:
            require_fresh_authority(self.replica, decision.record.authority)
            self._check_chain(state, decision.op)

    # ----- the steps -----------------------------------------------------------

    def _verify(self, credential: str | None) -> OperationClaims:
        if not credential:
            raise Denied("invalid_credential", "missing operation credential")
        try:
            kid = jwt.get_unverified_header(credential).get("kid")
            op = verify_operation_credential(credential, self.boundary_jwks.get(kid), self.audience)
        except (TokenError, jwt.PyJWTError) as exc:
            raise Denied("invalid_credential", f"operation credential rejected: {exc}") from exc
        if op.iss not in self.gateway_ids:
            raise Denied("invalid_credential", f"{op.iss!r} is not a gateway allowed to issue operation credentials")
        return op

    def _check_chain(self, state: AuthorityState, op: OperationClaims) -> list[GrantState]:
        if op.exp <= time.time():
            raise Denied("invalid_credential", "the operation credential expired")
        problems = state.chain_problems(op.grant_id)
        if problems:
            raise Denied("grant_inactive", "; ".join(problems))
        chain = state.grant_chain(op.grant_id)
        presented = chain[0]
        if (presented.tenant, presented.deployment_id, presented.run_id) != (op.tenant, op.act.sub, op.act.run):
            raise Denied("grant_inactive", "credential tenant, deployment or run does not match the grant")
        if (presented.subject, presented.purpose, presented.purpose_version) != (op.sub, op.purpose, op.purpose_version):
            raise Denied("grant_inactive", "credential subject or purpose does not match the grant")
        return chain

    def _check_read_matches(self, bundle: PolicyBundle, op: OperationClaims, request: ReadRequest) -> Dataset:
        tool = bundle.tools.get(op.tool)
        if tool is None:
            raise Denied("read_mismatch", f"tool {op.tool!r} is not in the active bundle")
        mapping = next((m for m in tool.reads if m.dataset == request.dataset), None)
        if mapping is None:
            raise Denied("read_mismatch", f"tool {op.tool!r} may not read dataset {request.dataset!r}")
        dataset = bundle.datasets.get(request.dataset)
        if dataset is None:
            raise Denied("read_mismatch", f"dataset {request.dataset!r} is not in the active bundle")
        approved_key = op.args.get(mapping.key_arg)
        if not isinstance(approved_key, str) or request.key != approved_key:
            raise Denied("read_mismatch", f"key {request.key!r} is not the approved {mapping.key_arg} {approved_key!r}")
        if op.resource != f"{dataset.resource_type}:{request.key}":
            raise Denied("read_mismatch", "the read does not match the approved resource")
        extra = [f for f in request.fields if f not in mapping.fields or f not in dataset.columns]
        if not request.fields or extra:
            raise Denied("read_mismatch", f"fields not approved for this tool: {extra or 'none requested'}")
        if request.destination != op.recipient:
            raise Denied("read_mismatch", f"destination {request.destination!r} is not the approved recipient {op.recipient!r}")
        return dataset

    def _check_scope(self, chain: list[GrantState], op: OperationClaims, resource: str, destination: str) -> None:
        for grant in chain:
            problems = call_problems(grant.scope, op.tool, resource, destination)
            if problems:
                where = "" if grant is chain[0] else f" (ancestor grant {grant.grant_id})"
                raise Denied("out_of_scope", problems[0] + where)

    def _policy_requests(self, state: AuthorityState, chain: list[GrantState], op: OperationClaims, request: ReadRequest) -> list[AccessRequest]:
        user, groups = subject_identity(state, chain[-1])
        resource = {"tenant": op.tenant, "dataset": request.dataset}
        context = policy_context(chain[0], request.destination)
        return [
            AccessRequest(service=DATA_SERVICE, user=user, groups=groups, resource=resource, access="select", context=context),
            AccessRequest(service=DATA_SERVICE, user=chain[0].deployment_id, groups=["deployments"], resource=resource, access="select", context=context),
        ]

    def _record(self, decision: ReadDecision, request: ReadRequest, chain: list[GrantState], authority: AuthorityCheckpoint | None,
                policy_version: str | None, policy_ids: list[str], started: float) -> DecisionRecord:
        op = decision.op
        resource = f"{decision.dataset.resource_type}:{request.key}" if decision.dataset else None
        return DecisionRecord(
            record_id=ids.new_id(ids.RECORD),
            tenant=decision.tenant,
            boundary="data",
            boundary_id=self.boundary_id,
            operation_id=decision.read_operation_id,
            parent_operation_id=decision.parent_operation_id,
            workflow_id=chain[-1].grant_id if chain else None,
            verdict=decision.verdict,
            reason=decision.reason,
            detail=decision.detail,
            restrictions=decision.restrictions,
            grant_id=op.grant_id if op else None,
            grant_chain=[g.grant_id for g in chain],
            subject=chain[-1].subject if chain else (op.sub if op else None),
            deployment_id=op.act.sub if op else None,
            run_id=op.act.run if op else None,
            mandate_id=chain[-1].mandate_id if chain else None,
            purpose=op.purpose if op else None,
            purpose_version=op.purpose_version if op else None,
            action=f"read:{request.dataset}",
            resource=resource,
            recipient=request.destination,
            request_digest=digest(request.model_dump(mode="json")),
            policy_version=policy_version,
            policy_ids=policy_ids,
            authority=authority or self.replica.checkpoint(),
            decided_at=time.time(),
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )


# ----- SQL -----------------------------------------------------------------------------


def build_select(dataset: Dataset, restrictions: dict) -> tuple[str, list]:
    """Return a parameterized ``SELECT`` (qmark style, ``?``) for an allowed read.

    Only the allowed columns are selected, masks are applied in SQL
    (redact -> '***', partial -> '***' || substr(col, -4), null -> NULL), and rows
    are limited to ``WHERE <key_column> IN (...)`` from ``restrictions["rows"]``.
    Identifiers come only from the bundle and must match ``^[a-z_][a-z0-9_]*$``;
    values are always bound parameters. Raises ValueError on anything unexpected.
    """
    columns = restrictions.get("columns") or []
    masks = restrictions.get("masks") or {}
    rows = restrictions.get("rows") or []
    if not columns:
        raise ValueError("no columns to select")
    if not rows:
        raise ValueError("no rows allowed: refusing to build an unfiltered query")
    for name in [dataset.table, dataset.key_column, *columns]:
        if not _IDENTIFIER.match(name):
            raise ValueError(f"unsafe SQL identifier {name!r}")
    unknown = [c for c in columns if c not in dataset.columns]
    if unknown:
        raise ValueError(f"columns not in dataset {dataset.name!r}: {unknown}")
    selected = []
    for column in columns:
        mask = masks.get(column)
        if mask is None:
            selected.append(f'"{column}"')
        elif mask == "redact":
            selected.append(f"'***' AS \"{column}\"")
        elif mask == "partial":
            selected.append(f"'***' || substr(\"{column}\", -4) AS \"{column}\"")
        elif mask == "null":
            selected.append(f'NULL AS "{column}"')
        else:
            raise ValueError(f"unknown mask {mask!r} for column {column!r}")
    prefix = f"{dataset.resource_type}:"
    keys = []
    for row in rows:
        if not isinstance(row, str) or not row.startswith(prefix):
            raise ValueError(f"row {row!r} is not a {dataset.resource_type!r} resource")
        keys.append(row[len(prefix):])
    placeholders = ", ".join("?" for _ in keys)
    sql = f'SELECT {", ".join(selected)} FROM "{dataset.table}" WHERE "{dataset.key_column}" IN ({placeholders})'
    return sql, keys
