"""Claims data decisions and verified Trino transport using fixed backend responses."""

import json
import time
from contextlib import contextmanager
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine

from warpy.core.bundle import Dataset, PolicyBundle, PurposeDef, ReadMapping, ToolArg, ToolManifest
from warpy.core.canonical import digest
from warpy.core.claims import Actor, OperationClaims
from warpy.core.evidence import AuthorityCheckpoint
from warpy.core.scope import Scope
from warpy.core.state import (
    AuthorityState, DeploymentState, GrantState, MandateState, PrincipalState, PurposeState, RunState, purpose_key,
)
from warpy.core.tokens import TYP_OPERATION, generate_private_key_pem, make_jwks, public_jwk, sign_jwt, verify_jwt
from warpy.enforce.auth import StaticJwks
from warpy.enforce.evidence_log import EvidenceLog
from warpy.ranger.pdp import RangerPdpClient
from warpy.reference.claims import data_service, seed
from warpy.reference.claims.trino_reader import TrinoReader

GATEWAY_KEY = generate_private_key_pem()
TRINO_KEY = generate_private_key_pem()
TRINO_JWKS = make_jwks(public_jwk(TRINO_KEY, "warpy-trino"))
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
        ranger_policy_versions={"71": 1},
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
        """The fixture has no control plane to catch up from."""

    def add_revoked_listener(self, listener) -> None:
        """Keep the same registration interface as the actual replica."""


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


def ranger_reply(request: httpx.Request) -> httpx.Response:
    """The fixture grants standing authority so the read decision can be tested independently."""
    body = json.loads(request.content)
    return httpx.Response(200, json={
        "requestId": body["requestId"], "decision": "ALLOW",
        "permissions": {"select": {"access": {"decision": "ALLOW", "policy": {"id": 71, "version": 1}}}},
    })


class TrinoFixture:
    """Record the protected query and return a fixed response in Trino's shape."""

    def __init__(self) -> None:
        self.probe_revision = "v1"
        self.probes = 0
        self.selects: list[str] = []
        self.continuations: list[str] = []
        self.continuation: dict | None = None
        self.statements: list[tuple[str, dict]] = []
        self.engine = MagicMock(spec=Engine)
        connection = self.engine.begin.return_value.__enter__.return_value
        connection.execute.side_effect = lambda statement, params=None: self.statements.append((str(statement), params or {}))
        self.payload: dict | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers["Authorization"].removeprefix("Bearer ")
        claims = verify_jwt(token, TRINO_JWKS, typ="JWT", issuer="warpy-trino", audience="warpy-trino")
        assert claims["sub"] == request.headers["X-Trino-User"]
        if request.method == "GET":
            self.continuations.append(claims["sub"])
            return httpx.Response(200, json=self.continuation)
        sql = request.content.decode()
        if "warpy_policy_probe" in sql:
            assert ":ranger-probe:" in claims["sub"]
            self.probes += 1
            return httpx.Response(200, json={
                "id": "probe01", "columns": [{"name": "marker"}], "data": [[self.probe_revision]],
            })
        assert claims["exp"] - claims["iat"] <= 10
        self.selects.append(sql)
        if self.payload is not None:
            return httpx.Response(200, json=self.payload)
        case = next(row for row in seed.CLAIMS if f"'{row['case_id']}'" in sql).copy()
        if ":quality-sampling:" in claims["sub"]:
            case.update(claimant_name="***", policy_number="***", claimant_phone="***", claimant_email="***")
        else:
            case.update(claimant_phone="***" + case["claimant_phone"][-4:], claimant_email="***")
        return httpx.Response(200, json={
            "id": "actual_trino_query_01",
            "columns": [{"name": field, "typeSignature": {"rawType": "varchar"}} for field in CLAIM_FIELDS],
            "data": [[case[field] for field in CLAIM_FIELDS]],
        })


@pytest.fixture
def world(tmp_path):
    db = tmp_path / "claims.db"
    seed.seed_claims_db(db)
    settings = data_service.DataServiceSettings(
        control_url="http://control.invalid", key_pem=generate_private_key_pem(), db_path=str(db),
        shared_api_key="legacy-secret", log_path=str(tmp_path / "log.db"), legacy_enabled=True,
        admin_tokens=["dev-responder"],
    )
    replica = FakeReplica(authority_state())
    log = EvidenceLog(settings.log_path)
    trino = TrinoFixture()
    reader = TrinoReader(
        "https://trino.invalid", private_key_pem=TRINO_KEY, ca_file="", bindings_database_url="",
        bindings_engine=trino.engine, client=httpx.Client(transport=httpx.MockTransport(trino)),
    )
    ranger = RangerPdpClient("http://127.0.0.1", client=httpx.Client(transport=httpx.MockTransport(ranger_reply)))
    app = data_service.create_app(
        settings, reader=reader, replica=replica, engine=ranger, evidence_log=log,
        boundary_jwks=StaticJwks(make_jwks(public_jwk(GATEWAY_KEY, "gateway-1"))),
    )
    return TestClient(app), replica, log, trino


def read(client: TestClient, token: str, case_id: str, dataset: str = "claims", fields=None):
    body = {"dataset": dataset, "key": case_id, "fields": fields or (CLAIM_FIELDS if dataset == "claims" else DOC_FIELDS),
            "destination": "agent"}
    return client.post("/v1/read", json=body, headers={"Authorization": f"Bearer {token}"})


def test_allowed_read_returns_native_response_and_query_receipt(world) -> None:
    client, _, log, trino = world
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
    assert receipt["query_id"] == "actual_trino_query_01"
    [binding] = [parameters for query, parameters in trino.statements if query.startswith("INSERT")]
    assert binding["grant"] == "grt_c184" and binding["parent_operation"] == "op_tool"
    assert binding["key"] == "C-184" and binding["read_operation"] == receipt["read_operation_id"]
    assert binding["principal"].startswith("warpy:acme:claim-review:")
    assert trino.statements[-1][1] == {"principal": binding["principal"]}


def test_read_budget_denies_fourth_read_without_a_trino_dispatch(world) -> None:
    client, _, log, trino = world
    token = credential("grt_c184", "claims/get_claim", "C-184", operation_id="op_read_budget")
    read_ids = []
    for _ in range(3):
        response = read(client, token, "C-184")
        assert response.status_code == 200, response.text
        read_ids.append(response.json()["receipt"]["read_operation_id"])
    assert len(set(read_ids)) == len(trino.selects) == 3

    statement_count = len(trino.statements)
    response = read(client, token, "C-184")
    assert response.status_code == 403, response.text
    body = response.json()
    assert body["reason"] == "behavior_limit"
    assert body["rule"] == "reads_per_operation"
    assert "receipt" not in body
    assert len(trino.selects) == 3
    assert len(trino.statements) == statement_count

    record, = log.records_for_operation(body["read_operation_id"])
    assert record.parent_operation_id == "op_read_budget"
    assert record.verdict == "deny" and record.reason == body["reason"]
    assert record.behavior is not None
    assert (record.behavior.rule, record.behavior.observed, record.behavior.limit) == ("reads_per_operation", 4, 3)
    assert record.behavior.strike_added
    assert log.outcomes_for_operation(record.operation_id) == []


def test_unverified_ranger_revision_blocks_query_and_binding(world) -> None:
    client, _, _, trino = world
    trino.probe_revision = "unmasked Ranger probe"
    response = read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184")
    assert response.status_code == 503
    assert not trino.selects and not trino.statements


def test_untrusted_trino_continuation_is_rejected(world) -> None:
    client, _, _, trino = world
    trino.payload = {"id": "q01", "nextUri": "https://untrusted.invalid/v1/statement/01"}
    response = read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184")
    assert response.status_code == 503
    assert trino.statements[-1][0].startswith("DELETE")


@pytest.mark.parametrize(
    ("error_name", "expected"),
    [("PERMISSION_DENIED", " (USER_ERROR, PERMISSION_DENIED)"), ("SELECT private SQL", " (USER_ERROR)")],
)
def test_trino_error_exposes_only_sanitized_codes(world, error_name: str, expected: str) -> None:
    client, _, _, trino = world
    trino.payload = {"id": "q01", "error": {
        "errorType": "USER_ERROR", "errorName": error_name, "message": "raw protected error details",
    }}
    response = read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184")
    assert response.status_code == 503
    assert response.json()["detail"] == f"Trino rejected the authorized query{expected}"


def test_native_trino_pagination_keeps_the_bound_identity_and_receipt(world) -> None:
    client, _, _, trino = world
    trino.payload = {
        "id": "real_query_45",
        "columns": [{"name": field} for field in CLAIM_FIELDS],
        "nextUri": "https://trino.invalid/v1/statement/executing/real_query_45/1",
    }
    row = seed.CLAIMS[0].copy()
    row["claimant_phone"] = "***0142"
    row["claimant_email"] = "***"
    trino.continuation = {"id": "real_query_45", "data": [[row[field] for field in CLAIM_FIELDS]]}
    result = read(client, credential("grt_c184", "claims/get_claim", "C-184"), "C-184").json()
    assert result["rows"] == [row]
    assert result["receipt"]["query_id"] == "real_query_45"
    [binding] = [params for statement, params in trino.statements if statement.startswith("INSERT")]
    assert trino.continuations == [binding["principal"]]
    assert trino.probes == 1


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


def test_same_unexpired_operation_credential_fails_after_run_suspension_or_revocation(world) -> None:
    client, replica, log, _ = world
    maya_token = credential("grt_c184", "claims/get_claim", "C-184", operation_id="op_reusable_maya")
    other_token = credential("grt_c185", "claims/get_claim", "C-185", operation_id="op_reusable_other")
    before = read(client, maya_token, "C-184")
    assert before.status_code == 200
    replica.state.runs["run_1"].status = "suspended"
    after = read(client, maya_token, "C-184")
    assert after.status_code == 403
    assert after.json()["reason"] == "grant_inactive"
    assert after.json()["read_operation_id"] != before.json()["receipt"]["read_operation_id"]
    assert read(client, other_token, "C-185").status_code == 200
    maya_records = [r for r in log.records() if r.parent_operation_id == "op_reusable_maya"]
    assert [r.verdict for r in maya_records] == ["allow", "deny"]
    assert maya_records[1].reason == "grant_inactive"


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
