"""Evidence: idempotent ingest, trace (reads + missing), chain verification, signed checkpoints."""

import time

from sqlalchemy import select

from warpy.control import db, evidence
from warpy.core import ids
from warpy.core.evidence import GENESIS_HASH, DecisionRecord, Outcome, seal


def make_chain(boundary_id: str, specs: list[dict]) -> list[dict]:
    """Seal records in order, like a boundary's local log would."""
    prev, records = GENESIS_HASH, []
    for spec in specs:
        record = DecisionRecord(
            record_id=ids.new_id(ids.RECORD),
            tenant="acme",
            boundary="data" if boundary_id.startswith("claims-data") else "gateway",
            boundary_id=boundary_id,
            reason="allowed",
            decided_at=time.time(),
            **({"action": "claims/get_claim"} | spec),
        )
        sealed = seal(record, prev)
        prev = sealed.hash
        records.append(sealed.model_dump(mode="json"))
    return records


def outcome(boundary_id: str, operation_id: str, status: str) -> dict:
    return Outcome(
        outcome_id=ids.new_id("out"), tenant="acme", boundary_id=boundary_id, operation_id=operation_id, status=status, at=time.time()
    ).model_dump(mode="json")


def ship(control, path: str, key: str, items: list[dict], boundary_id: str = "gateway-1"):
    return control.client.post(path, json={key: items}, headers=control.boundary_headers(boundary_id))


def seed_evidence(control) -> dict:
    """op_a: allowed tool call with one confirmed read; op_b: allowed, dispatched, never confirmed; op_c: denied."""
    gateway = make_chain(
        "gateway-1",
        [
            {"operation_id": "op_a", "verdict": "allow", "grant_id": "grt_1"},
            {"operation_id": "op_b", "verdict": "allow", "grant_id": "grt_1"},
            {"operation_id": "op_c", "verdict": "deny", "grant_id": "grt_2"},
        ],
    )
    data = make_chain(
        "claims-data-1", [{"operation_id": "op_read_a", "parent_operation_id": "op_a", "verdict": "allow", "action": "read:claims"}]
    )
    assert ship(control, "/v1/evidence/records", "records", gateway).json()["accepted"] == 3
    assert ship(control, "/v1/evidence/records", "records", data, "claims-data-1").status_code == 200
    gateway_outcomes = [
        outcome("gateway-1", "op_a", "dispatched"),
        outcome("gateway-1", "op_a", "confirmed"),
        outcome("gateway-1", "op_b", "dispatched"),
    ]
    assert ship(control, "/v1/evidence/outcomes", "outcomes", gateway_outcomes).json()["accepted"] == 3
    read_outcome = [outcome("claims-data-1", "op_read_a", "confirmed")]
    assert ship(control, "/v1/evidence/outcomes", "outcomes", read_outcome, "claims-data-1").status_code == 200
    return {"gateway": gateway, "data": data, "outcomes": gateway_outcomes}


def test_ingest_is_idempotent(control):
    shipped = seed_evidence(control)
    again = ship(control, "/v1/evidence/records", "records", shipped["gateway"])
    assert again.json() == {"accepted": 3, "new": 0}
    again = ship(control, "/v1/evidence/outcomes", "outcomes", shipped["outcomes"])
    assert again.json()["new"] == 0
    assert len(control.get("/v1/evidence/records", tenant="acme")) == 4
    assert len(control.get("/v1/evidence/records", tenant="acme", verdict="deny")) == 1
    assert len(control.get("/v1/evidence/records", boundary="claims-data-1")) == 1


def test_boundary_cannot_ship_another_boundarys_records(control):
    records = make_chain("claims-data-1", [{"operation_id": "op_x", "verdict": "allow"}])
    assert ship(control, "/v1/evidence/records", "records", records, "gateway-1").status_code == 403


def test_trace_links_reads_and_lists_missing_receipts(control):
    seed_evidence(control)
    trace = control.get("/v1/evidence/trace/op_a")
    assert [d["operation_id"] for d in trace["decisions"]] == ["op_a"]
    assert [o["status"] for o in trace["outcomes"]] == ["dispatched", "confirmed"]
    assert [r["operation_id"] for r in trace["reads"]] == ["op_read_a"]
    assert trace["reads"][0]["outcomes"][0]["status"] == "confirmed"
    assert trace["missing"] == []

    missing = control.get("/v1/evidence/trace/op_b")["missing"]
    assert missing == ["no receipt for op_b (dispatched, never confirmed)"]
    assert control.get("/v1/evidence/trace/op_c")["missing"] == []  # a deny needs no receipt
    control.get("/v1/evidence/trace/op_nope", expect=404)


def test_trace_distinguishes_shadow_decisions_from_observed_dispatches(control) -> None:
    records = make_chain("gateway-1", [
        {"operation_id": "op_shadow", "verdict": "allow", "enforced": False},
        {"operation_id": "op_old_observe", "verdict": "deny", "enforced": False},
    ])
    assert ship(control, "/v1/evidence/records", "records", records).json()["accepted"] == 2
    dispatched = outcome("gateway-1", "op_old_observe", "dispatched")
    assert ship(control, "/v1/evidence/outcomes", "outcomes", [dispatched]).json()["accepted"] == 1

    assert control.get("/v1/evidence/trace/op_shadow")["missing"] == []
    assert control.get("/v1/evidence/trace/op_old_observe")["missing"] == [
        "no receipt for op_old_observe (dispatched, never confirmed)"
    ]


def test_verify_passes_then_detects_tampering(control):
    seed_evidence(control)
    assert control.get("/v1/evidence/verify", tenant="acme") == {"ok": True, "problems": []}
    with control.app.state.store.write() as session:
        row = session.scalar(select(db.EvidenceRecord).where(db.EvidenceRecord.operation_id == "op_c"))
        row.record = {**row.record, "verdict": "allow"}
    result = control.get("/v1/evidence/verify", tenant="acme")
    assert result["ok"] is False
    assert any("content was modified" in p for p in result["problems"])
    assert any("store chain broken" in p for p in result["problems"])


def test_verify_detects_a_deleted_record(control):
    seed_evidence(control)
    with control.app.state.store.write() as session:
        session.delete(session.scalar(select(db.EvidenceRecord).where(db.EvidenceRecord.operation_id == "op_b")))
    problems = control.get("/v1/evidence/verify")["problems"]
    assert any("not linked" in p for p in problems)


def test_out_of_order_ingest_still_verifies(control):
    records = make_chain("gateway-1", [{"operation_id": f"op_{i}", "verdict": "allow"} for i in range(3)])
    ship(control, "/v1/evidence/records", "records", [records[2], records[0]])
    ship(control, "/v1/evidence/records", "records", [records[1]])
    assert control.get("/v1/evidence/verify")["ok"] is True


def test_checkpoint_signature_verifies_and_pins_the_store(control):
    seed_evidence(control)
    checkpoint = control.post("/v1/evidence/checkpoints")
    assert checkpoint["count"] == 4 and checkpoint["head_hash"].startswith("sha256:")
    assert evidence.checkpoint_valid(checkpoint)
    assert not evidence.checkpoint_valid({**checkpoint, "count": 3})
    control.post("/v1/evidence/checkpoints", role="viewer", expect=403)

    # Deleting the newest record leaves every chain looking fine except against the checkpoint.
    with control.app.state.store.write() as session:
        newest = session.scalar(select(db.EvidenceRecord).order_by(db.EvidenceRecord.ingest_seq.desc()).limit(1))
        session.delete(newest)
    problems = control.get("/v1/evidence/verify", tenant="acme")["problems"]
    assert any(checkpoint["checkpoint_id"] in p for p in problems)


def test_export_and_access_log(control):
    seed_evidence(control)
    control.post("/v1/evidence/checkpoints")
    export = control.get("/v1/evidence/export", tenant="acme")
    assert export["tenant"] == "acme" and len(export["records"]) == 4 and len(export["outcomes"]) == 4
    assert len(export["checkpoints"]) == 1 and export["public_key"].startswith("-----BEGIN PUBLIC KEY")
    assert export["checkpoints"][0]["public_key"] == export["public_key"]
    log = control.get("/v1/evidence/access-log")
    assert [entry["what"] for entry in log] == ["export"]
    assert log[0]["who"] == "vic" and log[0]["tenant"] == "acme"
