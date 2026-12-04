"""The claims reference scenario as plain Python objects, for enforce tests.

Mirrors ``governance.yaml`` (hand-written here so enforce tests do not depend on
the ranger compiler): a PolicyBundle, the seed events control would emit, and a
helper to sign grant tokens with the fake control's issuer key.
"""

import time

from warpy.core import events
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
from warpy.core.claims import Actor, GrantClaims
from warpy.core.scope import Scope
from warpy.core.tokens import TYP_GRANT, sign_jwt

from tests.enforce.fake_control import ISSUER_KID, FakeControl

CLAIM_FIELDS = ["case_id", "claimant_name", "claimant_phone", "claimant_email", "policy_number", "amount", "status", "description"]
AUDIENCES = ["claims-mcp", "claims-data"]


def _tool(name: str, args: dict[str, str], **extra) -> ToolManifest:
    return ToolManifest(
        server="claims",
        name=name,
        args=[ToolArg(name=n, type=t) for n, t in args.items()],
        resource="case:{case_id}",
        audiences=AUDIENCES,
        **extra,
    )


def _tools_policy(id_: str, tools: list[str], *, users=(), groups=(), purposes=(), effect="allow") -> Policy:
    return Policy(
        id=id_,
        name=id_,
        service=TOOLS_SERVICE,
        effect=effect,
        resources={"tenant": ["acme"], "server": ["claims"], "tool": tools},
        users=list(users),
        groups=list(groups),
        access=["invoke"],
        conditions={"purpose": list(purposes)} if purposes else {},
    )


def _data_policy(id_: str, datasets: list[str], *, users=(), groups=(), purposes=()) -> Policy:
    return Policy(
        id=id_,
        name=id_,
        service=DATA_SERVICE,
        resources={"tenant": ["acme"], "dataset": datasets},
        users=list(users),
        groups=list(groups),
        access=["select"],
        conditions={"purpose": list(purposes)} if purposes else {},
    )


def acme_bundle(version: str = "v1") -> PolicyBundle:
    tools = [
        _tool("get_claim", {"case_id": "string"}, reads=[ReadMapping(dataset="claims", key_arg="case_id", fields=CLAIM_FIELDS)]),
        _tool(
            "read_documents",
            {"case_id": "string"},
            reads=[ReadMapping(dataset="attachments", key_arg="case_id", fields=["attachment_id", "filename", "content"])],
        ),
        _tool("send_summary", {"case_id": "string", "recipient": "string", "summary": "string"}, recipient_arg="recipient"),
        _tool("approve_payment", {"case_id": "string", "amount": "number"}, risk="high"),
        _tool("export_case", {"case_id": "string", "recipient": "string"}, recipient_arg="recipient", risk="high"),
    ]
    return PolicyBundle(
        tenant="acme",
        version=version,
        purposes={
            "claim-review": PurposeDef(
                name="claim-review",
                version=3,
                trusted_issuers=["claims-system"],
                tools=["claims/get_claim", "claims/read_documents", "claims/send_summary", "claims/approve_payment"],
                destinations=["agent", "adjuster-inbox"],
                masks={"claims": {"claimant_phone": "partial", "claimant_email": "redact"}},
            ),
            "quality-sampling": PurposeDef(
                name="quality-sampling",
                version=1,
                trusted_issuers=["warpy-mandates"],
                tools=["claims/get_claim"],
                destinations=["agent", "quality-report"],
                masks={"claims": {"claimant_name": "redact", "claimant_phone": "redact", "claimant_email": "redact", "policy_number": "redact"}},
                denied_datasets=["attachments"],
            ),
        },
        tools={t.full_name: t for t in tools},
        datasets={
            "claims": Dataset(name="claims", table="claims", key_column="case_id", resource_type="case", columns=CLAIM_FIELDS),
            "attachments": Dataset(
                name="attachments",
                table="attachments",
                key_column="case_id",
                resource_type="case",
                columns=["attachment_id", "case_id", "filename", "content"],
            ),
        },
        policies=[
            _tools_policy("adjusters-use-claims-tools", ["get_claim", "read_documents", "send_summary", "approve_payment"], groups=["claims-adjusters"], purposes=["claim-review"]),
            _tools_policy("quality-mandates-read-claims", ["get_claim"], groups=["claims-quality"], purposes=["quality-sampling"]),
            _tools_policy("assistant-deployment-tools", ["get_claim", "send_summary", "approve_payment", "export_case"], users=["dep-claims-assistant"]),
            _tools_policy("specialist-deployment-tools", ["get_claim", "read_documents"], users=["dep-doc-specialist"]),
            _tools_policy("nightly-deployment-tools", ["get_claim"], users=["dep-nightly-report"]),
            _tools_policy("nobody-exports-claim-files", ["export_case"], groups=["public"], effect="deny"),
            _data_policy("adjusters-read-claims", ["claims", "attachments"], groups=["claims-adjusters"], purposes=["claim-review"]),
            _data_policy("quality-reads-claims", ["claims"], groups=["claims-quality"], purposes=["quality-sampling"]),
            _data_policy("claims-deployments-read", ["claims", "attachments"], users=["dep-claims-assistant", "dep-doc-specialist", "dep-nightly-report"]),
        ],
        mandates={
            "mdt-nightly-quality": MandateDef(
                id="mdt-nightly-quality",
                sponsor="sam",
                department="claims-quality",
                purpose="quality-sampling",
                deployment="dep-nightly-report",
                scope=Scope(tools=["claims/get_claim"], resources=["case:*"], recipients=["agent", "quality-report"]),
                review_date="2027-03-01",
            )
        },
    )


def grant_state(grant_id: str, subject: str, deployment: str, run: str, scope: Scope, *, parent: str | None = None,
                root: str | None = None, purpose: str = "claim-review", version: int = 3, mandate_id: str | None = None,
                ttl: float = 600.0) -> dict:
    return {
        "grant_id": grant_id,
        "tenant": "acme",
        "parent_id": parent,
        "root_id": root or grant_id,
        "depth": 0 if parent is None else 1,
        "subject": subject,
        "mandate_id": mandate_id,
        "deployment_id": deployment,
        "run_id": run,
        "purpose": purpose,
        "purpose_version": version,
        "scope": scope.model_dump(),
        "issued_at": time.time(),
        "expires_at": time.time() + ttl,
    }


MAYA_SCOPE = Scope(
    tools=["claims/get_claim", "claims/read_documents", "claims/send_summary", "claims/approve_payment"],
    resources=["case:C-184"],
    recipients=["agent", "adjuster-inbox"],
    can_delegate=True,
    max_depth=2,
    max_children=4,
)


def seed(control: FakeControl, *, with_bundle: bool = True) -> None:
    """Append the reference scenario's seed events to the fake control."""
    add = control.add
    for person, groups in [("maya", ["claims-adjusters"]), ("dev", ["claims-adjusters"]), ("sam", ["claims-quality"]), ("ed", ["interns"])]:
        add(events.PRINCIPAL_UPDATED, {"principal_id": person, "tenant": "acme", "groups": groups})
    add(events.PURPOSE_UPDATED, {"tenant": "acme", "name": "claim-review", "version": 3})
    add(events.PURPOSE_UPDATED, {"tenant": "acme", "name": "quality-sampling", "version": 1})
    for deployment in ["dep-claims-assistant", "dep-doc-specialist", "dep-nightly-report", "dep-rogue"]:
        add(events.DEPLOYMENT_UPDATED, {"deployment_id": deployment, "tenant": "acme", "agent_id": deployment, "version_id": f"{deployment}@1"})
    add(events.MANDATE_UPDATED, {"mandate_id": "mdt-nightly-quality", "tenant": "acme", "deployment_id": "dep-nightly-report", "purpose": "quality-sampling", "department": "claims-quality"})
    for run, deployment, parent in [("run-maya", "dep-claims-assistant", None), ("run-dev", "dep-claims-assistant", None),
                                    ("run-spec", "dep-doc-specialist", "run-maya"), ("run-night", "dep-nightly-report", None),
                                    ("run-ed", "dep-claims-assistant", None), ("run-rogue", "dep-rogue", None)]:
        add(events.RUN_UPDATED, {"run_id": run, "tenant": "acme", "deployment_id": deployment, "parent_run_id": parent})
    add(events.GRANT_ISSUED, grant_state("g-maya", "maya", "dep-claims-assistant", "run-maya", MAYA_SCOPE))
    add(events.GRANT_ISSUED, grant_state("g-dev", "dev", "dep-claims-assistant", "run-dev", MAYA_SCOPE.model_copy(update={"resources": ["case:C-200"]})))
    add(events.GRANT_ISSUED, grant_state(
        "g-spec", "maya", "dep-doc-specialist", "run-spec",
        Scope(tools=["claims/get_claim", "claims/read_documents"], resources=["case:C-184"], recipients=["agent"]),
        parent="g-maya", root="g-maya"))
    add(events.GRANT_ISSUED, grant_state(
        "g-night", "mandate:mdt-nightly-quality", "dep-nightly-report", "run-night",
        Scope(tools=["claims/get_claim"], resources=["case:*"], recipients=["agent", "quality-report"]),
        purpose="quality-sampling", version=1, mandate_id="mdt-nightly-quality"))
    add(events.GRANT_ISSUED, grant_state("g-ed", "ed", "dep-claims-assistant", "run-ed", MAYA_SCOPE))
    add(events.GRANT_ISSUED, grant_state("g-rogue", "maya", "dep-rogue", "run-rogue", MAYA_SCOPE))
    if with_bundle:
        add(events.POLICY_ACTIVATED, {"tenant": "acme", "version": "v1", "bundle": acme_bundle().model_dump(mode="json")})


def grant_token(control: FakeControl, grant_id: str, *, audience: str = "warpy-gateway", ttl: int = 600, key_pem: str | None = None) -> str:
    """Sign a grant token for a grant already in the fake control's events."""
    state = control.state_at(control.head_seq)
    grant = state.grants[grant_id]
    actors = [Actor(sub=g.deployment_id, run=g.run_id) for g in reversed(state.grant_chain(grant_id))]
    act = None
    for actor in actors:  # root first, so the presented grant's actor ends up outermost
        act = Actor(sub=actor.sub, run=actor.run, act=act)
    now = int(time.time())
    claims = GrantClaims(
        aud=audience,
        sub=grant.subject,
        tenant=grant.tenant,
        grant_id=grant.grant_id,
        parent_grant_id=grant.parent_id,
        root_grant_id=grant.root_id,
        act=act,
        purpose=grant.purpose,
        purpose_version=grant.purpose_version,
        scope=grant.scope,
        mandate_id=grant.mandate_id,
        iat=now,
        exp=now + ttl,
        jti=f"jti-{grant_id}-{now}",
    )
    return sign_jwt(claims.model_dump(mode="json", exclude_none=True), key_pem or control.issuer_key, kid=ISSUER_KID, typ=TYP_GRANT)
