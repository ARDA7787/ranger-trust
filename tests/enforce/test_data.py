"""The data boundary: allow, every deny reason of CONTRACTS §6, and build_select on real SQLite."""

import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from warpy.core import events
from warpy.core.claims import GrantClaims
from warpy.core.tokens import generate_private_key_pem, unverified_claims
from warpy.enforce.auth import JwksCache
from warpy.enforce.credentials import mint_operation_credential
from warpy.enforce.data import ReadDecider, ReadRequest, build_select
from warpy.enforce.evidence_log import EvidenceLog
from warpy.enforce.decide import Denied
from warpy.enforce.replica import Replica

from tests.enforce.fake_control import FakeControl
from tests.enforce.fake_ranger import fixture_ranger
from tests.enforce.fixtures import acme_bundle, grant_token, seed

GATEWAY, DATA = "gateway-1", "claims-data-1"
BUNDLE = acme_bundle()


class DataWorld:
    def __init__(self, tmp_path, *, with_bundle: bool = True, sync: bool = True) -> None:
        self.control = FakeControl()
        self.gateway_key, self.data_key = generate_private_key_pem(), generate_private_key_pem()
        self.control.register_boundary(GATEWAY, self.gateway_key)
        self.control.register_boundary(DATA, self.data_key)
        seed(self.control, with_bundle=with_bundle)
        self.replica = Replica("http://testserver", DATA, self.data_key, client=TestClient(self.control.app()))
        if sync:
            self.replica.sync_once()
        self.log = EvidenceLog(tmp_path / "data.db")
        jwks = JwksCache("http://testserver/v1/boundaries/jwks", client=TestClient(self.control.app()))
        self.decider = ReadDecider(DATA, self.replica, fixture_ranger(), self.log, jwks)

    def credential(self, grant_id: str, tool: str = "get_claim", args: dict | None = None, recipient: str = "agent",
                   *, key: str | None = None, kid: str = GATEWAY, manifest: bool = True, policy_version: str = "v1") -> str:
        grant = GrantClaims.model_validate(unverified_claims(grant_token(self.control, grant_id)))
        args = args or {"case_id": "C-184"}
        return mint_operation_credential(
            boundary_id=kid, key_pem=key or self.gateway_key, grant=grant, operation_id="op_tool_1", server="claims",
            tool_name=tool, tool=BUNDLE.tools[f"claims/{tool}"] if manifest else None, args=args,
            resource=f"case:{args['case_id']}", recipient=recipient, request_digest="sha256:x", policy_version=policy_version,
            chain_expires_at=time.time() + 600,
        )

    def read(self, credential: str, dataset: str = "claims", key: str = "C-184", fields: list[str] | None = None, destination: str = "agent"):
        request = ReadRequest(dataset=dataset, key=key, fields=fields or ["case_id", "claimant_name", "claimant_phone"], destination=destination)
        return self.decider.decide(credential, request)


@pytest.fixture
def world(tmp_path):
    return DataWorld(tmp_path)


def test_allowed_read_has_restrictions_and_linked_record(world):
    decision = world.read(world.credential("g-maya"))
    assert (decision.verdict, decision.reason) == ("allow", "allowed")
    assert decision.restrictions == {
        "rows": ["case:C-184"],
        "columns": ["case_id", "claimant_name", "claimant_phone"],
        "masks": {"claimant_phone": "partial"},
    }
    record = decision.record
    assert record.boundary == "data" and record.boundary_id == DATA
    assert record.operation_id == decision.read_operation_id != "op_tool_1"
    assert record.parent_operation_id == "op_tool_1" and record.workflow_id == "g-maya"
    assert record.action == "read:claims" and record.resource == "case:C-184" and record.recipient == "agent"
    assert record.policy_ids == ["106", "107"]
    assert record.restrictions == decision.restrictions


def test_mandate_read_gets_quality_masks(world):
    decision = world.read(world.credential("g-night", args={"case_id": "C-201"}), key="C-201",
                          fields=["case_id", "claimant_name", "policy_number", "amount"])
    assert decision.allowed, decision.detail
    assert decision.restrictions["masks"] == {"claimant_name": "redact", "policy_number": "redact"}


def test_invalid_credential(world):
    assert world.read("garbage").reason == "invalid_credential"
    assert world.read(None).reason == "invalid_credential"
    # Audience without claims-data (no manifest -> aud = [server]).
    assert world.read(world.credential("g-maya", manifest=False)).reason == "invalid_credential"
    # Signed by a key control does not know.
    assert world.read(world.credential("g-maya", key=generate_private_key_pem())).reason == "invalid_credential"
    # A registered boundary still needs to be in the allowlist of gateway issuers.
    assert world.read(world.credential("g-maya", key=world.data_key, kid=DATA)).reason == "invalid_credential"
    other_key = generate_private_key_pem()
    world.control.register_boundary("other-data", other_key)
    assert world.read(world.credential("g-maya", key=other_key, kid="other-data")).reason == "invalid_credential"
    assert all(r.verdict == "deny" for r in world.log.records())


def test_stale_authority(tmp_path):
    world = DataWorld(tmp_path, sync=False)
    assert world.read(world.credential("g-maya")).reason == "stale_authority"


def test_grant_inactive_uses_only_the_presented_grant(world):
    # Maya gets a second, separate grant; revoking the first must still deny reads under it.
    world.control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya", "g-spec"], "revocation_id": "rvk_1", "reason": "withdrawn"})
    world.replica.sync_once()
    assert world.read(world.credential("g-maya")).reason == "grant_inactive"
    assert world.read(world.credential("g-spec")).reason == "grant_inactive"
    assert world.read(world.credential("g-rogue")).reason != "grant_inactive"  # another grant of Maya's is unaffected


def test_read_rechecks_authority_after_the_decision(world):
    decision = world.read(world.credential("g-maya"))
    assert decision.allowed
    world.decider.check_before_read(decision)
    world.control.add(events.GRANT_REVOKED, {"grant_ids": ["g-maya"], "revocation_id": "rvk_1", "reason": "withdrawn"})
    world.replica.sync_once()
    with pytest.raises(Denied, match="stale_authority"):
        world.decider.check_before_read(decision)


def test_credential_requires_current_bundle(world):
    assert world.read(world.credential("g-maya", policy_version="v0")).reason == "policy_unavailable"


def test_policy_unavailable(tmp_path):
    world = DataWorld(tmp_path, with_bundle=False)
    assert world.read(world.credential("g-maya")).reason == "policy_unavailable"


@pytest.mark.parametrize(
    "overrides",
    [
        {"key": "C-185"},  # not the approved key
        {"fields": ["case_id", "secret_notes"]},  # field not approved
        {"destination": "adjuster-inbox"},  # not the approved recipient
        {"dataset": "attachments", "fields": ["attachment_id"]},  # get_claim may not read attachments
    ],
)
def test_read_mismatch(world, overrides):
    assert world.read(world.credential("g-maya"), **overrides).reason == "read_mismatch"


def test_dataset_denied(world):
    credential = world.credential("g-night", tool="read_documents", args={"case_id": "C-201"})
    decision = world.read(credential, dataset="attachments", key="C-201", fields=["attachment_id", "filename"])
    assert decision.reason == "dataset_denied"


def test_out_of_scope(world):
    decision = world.read(world.credential("g-maya", args={"case_id": "C-200"}), key="C-200")
    assert (decision.reason, decision.detail) == ("out_of_scope", "resource 'case:C-200' not in grant scope")


def test_policy_denied(world):
    assert world.read(world.credential("g-ed")).reason == "policy_denied"


def test_deployment_denied(world):
    assert world.read(world.credential("g-rogue")).reason == "deployment_denied"


def test_evidence_unavailable(world):
    world.log.close()
    decision = world.read(world.credential("g-maya"))
    assert (decision.verdict, decision.reason, decision.restrictions) == ("deny", "evidence_unavailable", {})


# ----- build_select -------------------------------------------------------------------


@pytest.fixture
def claims_db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE claims (case_id TEXT, claimant_name TEXT, claimant_phone TEXT, claimant_email TEXT, policy_number TEXT, amount REAL, status TEXT, description TEXT)")
    db.executemany(
        "INSERT INTO claims VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            ("C-184", "Ana Ruiz", "555-0101-1234", "ana@example.com", "P-1", 1200.0, "open", "hail"),
            ("C-185", "Bo Lee", "555-0102-5678", "bo@example.com", "P-2", 300.0, "open", "flood"),
            ("C-200", "Cy Dee", "555-0103-9999", "cy@example.com", "P-3", 50.0, "closed", "theft"),
        ],
    )
    return db


def test_build_select_applies_masks_and_row_filter_in_sql(claims_db):
    restrictions = {
        "rows": ["case:C-184"],
        "columns": ["case_id", "claimant_name", "claimant_phone", "claimant_email", "amount"],
        "masks": {"claimant_name": "null", "claimant_phone": "partial", "claimant_email": "redact"},
    }
    sql, params = build_select(BUNDLE.datasets["claims"], restrictions)
    assert params == ["C-184"] and "?" in sql
    rows = claims_db.execute(sql, params).fetchall()
    assert rows == [("C-184", None, "***1234", "***", 1200.0)]
    names = [d[0] for d in claims_db.execute(sql, params).description]
    assert names == restrictions["columns"]


def test_build_select_multiple_rows_and_injection_stays_a_parameter(claims_db):
    dataset = BUNDLE.datasets["claims"]
    sql, params = build_select(dataset, {"rows": ["case:C-184", "case:C-185"], "columns": ["case_id"], "masks": {}})
    assert sorted(claims_db.execute(sql, params).fetchall()) == [("C-184",), ("C-185",)]
    sql, params = build_select(dataset, {"rows": ["case:C-184' OR '1'='1"], "columns": ["case_id"], "masks": {}})
    assert claims_db.execute(sql, params).fetchall() == []


@pytest.mark.parametrize(
    "restrictions",
    [
        {"rows": [], "columns": ["case_id"]},  # never an unfiltered query
        {"rows": ["case:C-184"], "columns": []},
        {"rows": ["case:C-184"], "columns": ["not_a_column"]},
        {"rows": ["case:C-184"], "columns": ['case_id" FROM x; --']},
        {"rows": ["user:C-184"], "columns": ["case_id"]},  # wrong resource type
        {"rows": ["case:C-184"], "columns": ["case_id"], "masks": {"case_id": "hash"}},
    ],
)
def test_build_select_rejects_unsafe_input(restrictions):
    with pytest.raises(ValueError):
        build_select(BUNDLE.datasets["claims"], restrictions)


def test_build_select_rejects_unsafe_table_name():
    dataset = BUNDLE.datasets["claims"].model_copy(update={"table": "claims; DROP TABLE x"})
    with pytest.raises(ValueError):
        build_select(dataset, {"rows": ["case:C-184"], "columns": ["case_id"]})
