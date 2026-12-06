"""Claims data service: per-read decisions, masks in SQL, receipts, bindings, legacy cutover.

Uses the real warpy.enforce ReadDecider and EvidenceLog with a fake replica
(a fixed AuthorityState) so the test runs offline and fast.
"""

import sqlite3
import time
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from warpy.core.bundle import Dataset, Policy, PolicyBundle, PurposeDef, ReadMapping, ToolArg, ToolManifest
from warpy.core.canonical import digest
from warpy.core.claims import Actor, OperationClaims
from warpy.core.evidence import AuthorityCheckpoint
from warpy.core.scope import Scope
from warpy.core.state import (
    AuthorityState, DeploymentState, GrantState, MandateState, PrincipalState, PurposeState, RunState, purpose_key,
)
from warpy.core.tokens import TYP_OPERATION, generate_private_key_pem, make_jwks, public_jwk, sign_jwt
from warpy.enforce.auth import StaticJwks
from warpy.enforce.evidence_log import EvidenceLog
from warpy.reference.claims import data_service, seed

GATEWAY_KEY = generate_private_key_pem()
CLAIM_FIELDS = ["case_id", "claimant_name", "claimant_phone", "claimant_email", "policy_number", "amount", "status", "description"]
DOC_FIELDS = ["attachment_id", "filename", "content"]


def bundle() -> PolicyBundle:
    reads_claims = [ReadMapping(dataset="claims", key_arg="case_id", fields=CLAIM_FIELDS)]
    reads_docs = [ReadMapping(dataset="attachments", key_arg="case_id", fields=DOC_FIELDS)]
    tool = lambda name, reads: ToolManifest(server="claims", name=name, args=[ToolArg(name="case_id")],
                                            resource="case:{case_id}", reads=reads, audiences=["claims-mcp", "claims-data"])
    return PolicyBundle(
        tenant="acme", version="v1",
        purposes={
            "claim-review": PurposeDef(name="claim-review", version=3, trusted_issuers=["claims-system"],
                                       tools=["claims/*"], destinations=["agent", "adjuster-inbox"],
                                       masks={"claims": {"claimant_phone": "partial", "claimant_email": "redact"}}),
            "quality-sampling": PurposeDef(name="quality-sampling", version=1, trusted_issuers=["warpy-mandates"],
                                           tools=["claims/get_claim"], destinations=["agent"],
                                           masks={"claims": {"claimant_name": "redact", "claimant_phone": "redact",
                                                             "claimant_email": "redact", "policy_number": "redact"}},
                                           denied_datasets=["attachments"]),
        },
        tools={"claims/get_claim": tool("get_claim", reads_claims), "claims/read_documents": tool("read_documents", reads_docs)},
        datasets={
            "claims": Dataset(name="claims", table="claims", key_column="case_id", resource_type="case", columns=CLAIM_FIELDS),
            "attachments": Dataset(name="attachments", table="attachments", key_column="case_id", resource_type="case",
                                   columns=["attachment_id", "case_id", "filename", "content"]),
        },
        policies=[
            Policy(id="p1", name="adjusters", service="agent-data", resources={"tenant": ["acme"], "dataset": ["*"]},
                   groups=["claims-adjusters"], access=["select"], conditions={"purpose": ["claim-review"]}),
            Policy(id="p2", name="quality", service="agent-data", resources={"tenant": ["acme"], "dataset": ["claims", "attachments"]},
                   groups=["claims-quality"], access=["select"], conditions={"purpose": ["quality-sampling"]}),
            Policy(id="p3", name="deployments", service="agent-data", resources={"tenant": ["acme"], "dataset": ["*"]},
                   users=["dep-claims-assistant", "dep-nightly-report"], access=["select"]),
        ],
    )


def grant(grant_id: str, subject: str, deployment: str, run: str, purpose: str, version: int, resources: list[str],
          mandate_id: str | None = None) -> GrantState:
    return GrantState(grant_id=grant_id, tenant="acme", root_id=grant_id, subject=subject, mandate_id=mandate_id,
                      deployment_id=deployment, run_id=run, purpose=purpose, purpose_version=version,
                      scope=Scope(tools=["claims/*"], resources=resources, recipients=["agent"]),
                      issued_at=time.time(), expires_at=time.time() + 600)


def authority_state() -> AuthorityState:
    grants = [
        grant("grt_c184", "maya", "dep-claims-assistant", "run_1", "claim-review", 3, ["case:C-184"]),
        grant("grt_c185", "maya", "dep-claims-assistant", "run_2", "claim-review", 3, ["case:C-185"]),
        grant("grt_night", "mandate:mdt-nightly-quality", "dep-nightly-report", "run_3", "quality-sampling", 1, ["case:*"],
              mandate_id="mdt-nightly-quality"),
    ]
    return AuthorityState(
        seq=10,
        grants={g.grant_id: g for g in grants},
        runs={g.run_id: RunState(run_id=g.run_id, tenant="acme", deployment_id=g.deployment_id) for g in grants},
        deployments={d: DeploymentState(deployment_id=d, tenant="acme", agent_id=d, version_id=d + "@1")
                     for d in ["dep-claims-assistant", "dep-nightly-report"]},
        principals={"maya": PrincipalState(principal_id="maya", tenant="acme", groups=["claims-adjusters"])},
        purposes={purpose_key("acme", n, v): PurposeState(tenant="acme", name=n, version=v)
                  for n, v in [("claim-review", 3), ("quality-sampling", 1)]},
        mandates={"mdt-nightly-quality": MandateState(mandate_id="mdt-nightly-quality", tenant="acme",
                                                      deployment_id="dep-nightly-report", purpose="quality-sampling",
                                                      department="claims-quality")},
        bundles={"acme": bundle()},
    )


class FakeReplica:
    """Just enough of warpy.enforce.replica.Replica for the decider and healthz."""

    def __init__(self, state: AuthorityState) -> None:
        self.state = state
        self.fresh = True

    @contextmanager
    def locked(self):
        yield self.state

    def checkpoint(self) -> AuthorityCheckpoint:
        return AuthorityCheckpoint(seq=self.state.seq, lease_until=time.time() + (10 if self.fresh else -10), fresh=self.fresh)

    def policy_versions(self) -> dict[str, str]:
        return {tenant: b.version for tenant, b in self.state.bundles.items()}

    def ensure_known(self, grant_id: str) -> None:
        """The fake has no control plane to catch up from."""


def credential(grant_id: str, tool: str, case_id: str, *, operation_id: str = "op_tool") -> str:
    g = authority_state().grants[grant_id]
    now = int(time.time())
    args = {"case_id": case_id}
    claims = OperationClaims(
        iss="gateway-1", aud=["claims-mcp", "claims-data"], sub=g.subject, tenant="acme",
        act=Actor(sub=g.deployment_id, run=g.run_id), grant_id=grant_id, operation_id=operation_id,
        purpose=g.purpose, purpose_version=g.purpose_version, tool=tool, args=args, resource=f"case:{case_id}",
        recipient="agent", request_digest=digest({"tool": tool, "args": args}), policy_version="v1",
        iat=now, exp=now + 60, jti=operation_id,
    )
    return sign_jwt(claims.model_dump(exclude_none=True), GATEWAY_KEY, kid="gateway-1", typ=TYP_OPERATION)


@pytest.fixture
def world(tmp_path):
    db = tmp_path / "claims.db"
    seed.seed_claims_db(db)
    settings = data_service.DataServiceSettings(
        control_url="http://control.invalid", key_pem=generate_private_key_pem(), db_path=str(db),
        shared_api_key="legacy-secret", log_path=str(tmp_path / "log.db"), bindings_path=str(tmp_path / "bindings.db"),
    )
    replica = FakeReplica(authority_state())
    log = EvidenceLog(settings.log_path)
    app = data_service.create_app(settings, replica=replica, evidence_log=log,
                                  boundary_jwks=StaticJwks(make_jwks(public_jwk(GATEWAY_KEY, "gateway-1"))))
    return TestClient(app), replica, log, settings


def read(client: TestClient, token: str, case_id: str, dataset: str = "claims", fields=None):
    body = {"dataset": dataset, "key": case_id, "fields": fields or (CLAIM_FIELDS if dataset == "claims" else DOC_FIELDS),
            "destination": "agent"}
    return client.post("/v1/read", json=body, headers={"Authorization": f"Bearer {token}"})


def test_allowed_read_applies_claim_review_masks_and_returns_a_receipt(world) -> None:
    client, _, log, settings = world
    response = read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184")
    assert response.status_code == 200, response.text
    row = response.json()["rows"][0]
    assert row["claimant_name"] == "Ana Ruiz"
    assert row["claimant_phone"] == "***0142"
    assert row["claimant_email"] == "***"
    receipt = response.json()["receipt"]
    assert receipt["parent_operation_id"] == "op_tool" and receipt["row_count"] == 1
    assert receipt["masked_fields"] == ["claimant_email", "claimant_phone"]
    outcomes = log.outcomes_for_operation(receipt["read_operation_id"])
    assert [o.status for o in outcomes] == ["confirmed"] and outcomes[0].receipt["query_id"] == receipt["query_id"]
    binding = sqlite3.connect(settings.bindings_path).execute(
        "SELECT grant_id, parent_operation_id FROM read_bindings WHERE read_operation_id = ?",
        (receipt["read_operation_id"],)).fetchone()
    assert binding == ("grt_c184", "op_tool")


def test_quality_sampling_deidentifies_the_same_claim(world) -> None:
    client, *_ = world
    row = read(client, credential("grt_night", "claims/get_claim", "C-184"), "C-184").json()["rows"][0]
    assert row["claimant_name"] == "***" and row["policy_number"] == "***"
    assert row["amount"] == 4820.0


def test_quality_sampling_cannot_read_attachments(world) -> None:
    client, *_ = world
    response = read(client, credential("grt_night", "claims/read_documents", "C-184"), "C-184", dataset="attachments")
    assert response.status_code == 403
    assert response.json()["reason"] == "dataset_denied"


def test_read_must_match_the_approved_tool_call(world) -> None:
    client, *_ = world
    token = credential("grt_c184", "claims/get_claim", "C-184")
    assert read(client, token, "C-185").json()["reason"] == "read_mismatch"  # other key
    assert read(client, token, "C-184", dataset="attachments").json()["reason"] == "read_mismatch"  # other dataset


def test_grant_scope_is_enforced_per_grant(world) -> None:
    client, *_ = world
    response = read(client, credential("grt_c184", "claims/get_claim", "C-185"), "C-185")
    assert response.status_code == 403 and response.json()["reason"] == "out_of_scope"


def test_revoking_one_grant_leaves_the_other_working(world) -> None:
    client, replica, log, _ = world
    replica.state.grants["grt_c184"].status = "revoked"
    denied = read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184")
    assert denied.json()["reason"] == "grant_inactive"
    assert read(client, credential("grt_c185", "claims/get_claim", "C-185"), "C-185").status_code == 200
    # The deny was recorded too.
    assert any(r.reason == "grant_inactive" and r.boundary == "data" for r in log.records())


def test_stale_replica_and_bad_credential_fail_closed(world) -> None:
    client, replica, *_ = world
    assert read(client, "not-a-jwt", "C-184").json()["reason"] == "invalid_credential"
    replica.fresh = False
    assert read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184").json()["reason"] == "stale_authority"


def test_legacy_shared_key_route_until_cutover(world) -> None:
    client, *_ = world
    ok = client.get("/legacy/claims/C-184", headers={"X-Claims-Api-Key": "legacy-secret"})
    assert ok.status_code == 200 and ok.json()["claimant_phone"] == "+1-555-0142"  # unmasked: why it must go
    assert client.get("/legacy/claims/C-184", headers={"X-Claims-Api-Key": "wrong"}).status_code == 401
    assert client.post("/admin/cutover", headers={"Authorization": "Bearer dev-viewer"}).status_code == 403
    assert client.post("/admin/cutover", headers={"Authorization": "Bearer dev-responder"}).json() == {"legacy_enabled": False}
    assert client.get("/legacy/claims/C-184", headers={"X-Claims-Api-Key": "legacy-secret"}).status_code == 401
    assert client.get("/healthz").json()["legacy_enabled"] is False


def test_healthz_reports_freshness(world) -> None:
    client, *_ = world
    health = client.get("/healthz").json()
    assert health["fresh"] is True and health["seq"] == 10 and health["policy_versions"] == {"acme": "v1"}
