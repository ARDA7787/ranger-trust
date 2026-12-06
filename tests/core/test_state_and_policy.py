"""AuthorityState event application, chain checks, policy evaluation and evidence chain."""

import time

from warpy.core import events
from warpy.core.bundle import AccessRequest, Policy, evaluate
from warpy.core.bundle import PolicyBundle
from warpy.core.canonical import digest
from warpy.core.events import Event
from warpy.core.evidence import DecisionRecord, seal, verify_chain, GENESIS_HASH
from warpy.core.scope import Scope
from warpy.core.state import AuthorityState


def event(seq: int, type_: str, data: dict, tenant: str = "acme") -> Event:
    return Event(seq=seq, tenant=tenant, type=type_, at=time.time(), data=data)


def grant(grant_id: str, parent: str | None, run: str, deployment: str = "dep-a", **extra) -> dict:
    data = {
        "grant_id": grant_id,
        "tenant": "acme",
        "parent_id": parent,
        "root_id": "g1",
        "subject": "maya",
        "deployment_id": deployment,
        "run_id": run,
        "purpose": "claim-review",
        "purpose_version": 3,
        "scope": Scope(tools=["claims/*"]).model_dump(),
        "issued_at": time.time(),
        "expires_at": time.time() + 600,
    }
    data.update(extra)
    return data


def seeded_state() -> AuthorityState:
    state = AuthorityState()
    seq = 0
    for type_, data in [
        (events.PRINCIPAL_UPDATED, {"principal_id": "maya", "tenant": "acme", "groups": ["claims-adjusters"]}),
        (events.PURPOSE_UPDATED, {"tenant": "acme", "name": "claim-review", "version": 3}),
        (events.DEPLOYMENT_UPDATED, {"deployment_id": "dep-a", "tenant": "acme", "agent_id": "a", "version_id": "a@1"}),
        (events.RUN_UPDATED, {"run_id": "r1", "tenant": "acme", "deployment_id": "dep-a"}),
        (events.RUN_UPDATED, {"run_id": "r2", "tenant": "acme", "deployment_id": "dep-a", "parent_run_id": "r1"}),
        (events.GRANT_ISSUED, grant("g1", None, "r1")),
        (events.GRANT_ISSUED, grant("g2", "g1", "r2", depth=1)),
    ]:
        seq += 1
        state.apply(event(seq, type_, data))
    return state


def test_healthy_chain_has_no_problems():
    state = seeded_state()
    assert state.chain_problems("g2") == []
    assert [g.grant_id for g in state.grant_chain("g2")] == ["g2", "g1"]


def test_revoking_parent_blocks_child():
    state = seeded_state()
    state.apply(event(100, events.GRANT_REVOKED, {"grant_ids": ["g1"], "revocation_id": "rvk_1", "reason": "test"}))
    assert "grant g1 is revoked" in state.chain_problems("g2")


def test_old_events_are_ignored():
    state = seeded_state()
    assert state.apply(event(1, events.GRANT_REVOKED, {"grant_ids": ["g1"], "revocation_id": "x", "reason": ""})) is False
    assert state.chain_problems("g1") == []


def test_disabled_subject_retired_purpose_suspended_deployment():
    state = seeded_state()
    state.apply(event(50, events.PRINCIPAL_UPDATED, {"principal_id": "maya", "tenant": "acme", "status": "disabled"}))
    assert "subject maya is not active" in state.chain_problems("g2")
    state = seeded_state()
    state.apply(event(50, events.PURPOSE_UPDATED, {"tenant": "acme", "name": "claim-review", "version": 3, "status": "retired"}))
    assert "purpose claim-review@3 is not active" in state.chain_problems("g1")
    state = seeded_state()
    state.apply(
        event(50, events.DEPLOYMENT_UPDATED, {"deployment_id": "dep-a", "tenant": "acme", "agent_id": "a", "version_id": "a@1", "status": "suspended"})
    )
    assert "deployment dep-a is not active" in state.chain_problems("g1")


def test_unknown_and_expired_grants():
    state = seeded_state()
    assert state.chain_problems("nope") == ["unknown grant nope"]
    assert "grant g1 expired" in state.chain_problems("g1", now=time.time() + 3600)


def test_cross_tenant_deployment_is_rejected():
    state = seeded_state()
    state.apply(
        event(50, events.DEPLOYMENT_UPDATED, {"deployment_id": "dep-a", "tenant": "globex", "agent_id": "a", "version_id": "a@1"})
    )
    assert "deployment dep-a is not active" in state.chain_problems("g1")


def test_policy_pause_removes_only_the_tenants_active_bundle():
    state = seeded_state()
    state.bundles = {
        "acme": PolicyBundle(tenant="acme", version="v1"),
        "globex": PolicyBundle(tenant="globex", version="v2"),
    }
    state.apply(event(50, events.POLICY_PAUSED, {"tenant": "acme", "version": "v1"}))
    assert set(state.bundles) == {"globex"}
    assert state.chain_problems("g2") == []


def test_cyclic_grant_chain_is_rejected():
    state = seeded_state()
    state.grants["g1"].parent_id = "g2"
    assert state.chain_problems("g2") == ["grant chain contains a cycle at g2"]


POLICIES = [
    Policy(
        id="p1",
        name="adjusters",
        service="agent-tools",
        resources={"tenant": ["acme"], "server": ["claims"], "tool": ["get_claim", "export_case"]},
        groups=["claims-adjusters"],
        access=["invoke"],
        conditions={"purpose": ["claim-review"]},
    ),
    Policy(
        id="p2",
        name="no-export",
        service="agent-tools",
        effect="deny",
        resources={"tenant": ["*"], "server": ["claims"], "tool": ["export_case"]},
        groups=["public"],
        access=["invoke"],
    ),
]


def request(tool: str, context: dict) -> AccessRequest:
    return AccessRequest(
        service="agent-tools",
        user="maya",
        groups=["claims-adjusters"],
        resource={"tenant": "acme", "server": "claims", "tool": tool},
        access="invoke",
        context=context,
    )


def test_policy_allow_deny_and_missing_context():
    assert evaluate(POLICIES, request("get_claim", {"purpose": "claim-review"})).allowed
    denied = evaluate(POLICIES, request("export_case", {"purpose": "claim-review"}))
    assert not denied.allowed and denied.policy_id == "p2"
    assert not evaluate(POLICIES, request("get_claim", {})).allowed  # missing purpose fails closed
    assert not evaluate(POLICIES, request("get_claim", {"purpose": "marketing"})).allowed


def test_evidence_chain_detects_tampering():
    records, prev = [], GENESIS_HASH
    for i in range(3):
        record = seal(
            DecisionRecord(
                record_id=f"rec_{i}", tenant="acme", boundary="gateway", boundary_id="gateway-1",
                operation_id=f"op_{i}", verdict="allow", reason="ok", action="claims/get_claim", decided_at=time.time(),
            ),
            prev,
        )
        records.append(record)
        prev = record.hash
    assert verify_chain(records) == []
    records[1] = records[1].model_copy(update={"verdict": "deny"})
    assert verify_chain(records) != []


def test_evidence_chain_accepts_records_sealed_before_detail_was_added():
    record = DecisionRecord(
        record_id="rec_legacy", tenant="acme", boundary="gateway", boundary_id="gateway-1",
        operation_id="op_legacy", verdict="deny", reason="out_of_scope", action="claims/get_claim",
        decided_at=1.0,
    )
    legacy_content = record.model_dump(mode="json", exclude={"hash", "detail"})
    legacy_record = DecisionRecord.model_validate({**legacy_content, "hash": digest(legacy_content)})
    assert verify_chain([legacy_record]) == []
    assert verify_chain([legacy_record.model_copy(update={"detail": "A different explanation"})])
