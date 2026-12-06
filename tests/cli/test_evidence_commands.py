"""Evidence commands: trace rendering (allow, deny, missing receipt), export, verify, checkpoint."""

import json

from warpy.cli.evidence_commands import trace_lines
from warpy.core.evidence import DecisionRecord, Outcome


def record(**overrides) -> dict:
    """A real DecisionRecord (validated by core), dumped the way control serves it."""
    base = dict(
        record_id="rec_1", tenant="acme", boundary="gateway", boundary_id="gateway-1", operation_id="op_tool",
        verdict="allow", reason="allowed", grant_id="grt_1", subject="maya", deployment_id="dep-claims-assistant",
        run_id="run_1", purpose="claim-review", purpose_version=3, action="claims/get_claim", resource="case:C-184",
        recipient="agent", policy_version="v3", decided_at=1000.0,
    )
    return DecisionRecord(**{**base, **overrides}).model_dump(mode="json")


def outcome(operation_id: str, status: str, at: float, receipt: dict | None = None) -> dict:
    return Outcome(outcome_id=f"out_{operation_id}_{status}", tenant="acme", boundary_id="b", operation_id=operation_id,
                   status=status, at=at, receipt=receipt).model_dump(mode="json")


TRACE = {
    "operation_id": "op_tool",
    "decisions": [record()],
    "outcomes": [outcome("op_tool", "dispatched", 1000.1)],
    "reads": [
        {
            "operation_id": "op_read_1",
            "decisions": [record(record_id="rec_2", boundary="data", boundary_id="claims-data-1", operation_id="op_read_1",
                                 parent_operation_id="op_tool", action="read:claims",
                                 restrictions={"rows": ["case:C-184"], "masks": {"claimant_phone": "partial"}})],
            "outcomes": [outcome("op_read_1", "confirmed", 1000.2, {"query_id": "q_1", "row_count": 1, "masked_fields": ["claimant_phone"]})],
            "reads": [],
            "missing": [],
        },
        {
            "operation_id": "op_read_2",
            "decisions": [record(record_id="rec_3", boundary="data", boundary_id="claims-data-1", operation_id="op_read_2",
                                 parent_operation_id="op_tool", action="read:attachments", verdict="deny", reason="dataset_denied")],
            "outcomes": [],
            "reads": [],
            "missing": [],
        },
    ],
    "missing": ["no receipt for op_tool (dispatched, never confirmed)"],
}


def test_trace_lines_show_tool_then_reads_then_missing():
    text = "\n".join(trace_lines(TRACE))
    lines = text.splitlines()
    assert lines[0] == "operation op_tool"
    assert lines[1].startswith("  ✔ ALLOW  claims/get_claim  [gateway gateway-1]  reason: allowed")
    assert "subject maya · deployment dep-claims-assistant · run run_1 · grant grt_1 · purpose claim-review@3" in text
    assert "outcomes: dispatched" in text
    # reads are nested under the tool operation, in order
    assert text.index("├─ data read") < text.index("operation op_read_1") < text.index("└─ data read") < text.index("operation op_read_2")
    assert "✔ ALLOW  read:claims  [data claims-data-1]" in text
    assert 'restrictions {"masks":{"claimant_phone":"partial"},"rows":["case:C-184"]}' in text
    assert "confirmed (query q_1, 1 row(s), masked claimant_phone)" in text
    assert "✘ DENY  read:attachments  [data claims-data-1]  reason: dataset_denied" in text
    assert lines[-2] == "MISSING"
    assert lines[-1] == "  ✘ no receipt for op_tool (dispatched, never confirmed)"


def test_trace_marks_observe_mode_and_empty_missing():
    observed = {"operation_id": "op_x", "decisions": [record(operation_id="op_x", verdict="deny", reason="out_of_scope", enforced=False)],
                "outcomes": [], "reads": [], "missing": []}
    text = "\n".join(trace_lines(observed))
    assert "✘ DENY" in text and "(observe mode: NOT enforced)" in text
    assert "MISSING: none" in text


def test_trace_without_decisions_says_so():
    text = "\n".join(trace_lines({"operation_id": "op_y", "decisions": [], "outcomes": [], "reads": [], "missing": []}))
    assert "✘ no decision record for this operation" in text


def test_trace_command(fake, run_cli):
    fake.respond("GET", "/v1/evidence/trace/op_tool", TRACE)
    result = run_cli("trace", "op_tool")
    assert result.exit_code == 0, result.output
    assert "MISSING" in result.stdout


def test_export_to_file(fake, run_cli, tmp_path):
    fake.respond("GET", "/v1/evidence/export", {"tenant": "acme", "exported_at": 1.0, "records": [record()], "outcomes": [], "checkpoints": [], "public_key": "pk"})
    out = tmp_path / "evidence.json"
    result = run_cli("export", "--out", str(out))
    assert result.exit_code == 0, result.output
    assert "1 records, 0 outcomes, 0 checkpoints" in result.stdout
    assert json.loads(out.read_text())["tenant"] == "acme"
    assert fake.last("GET", "/v1/evidence/export").query == {"tenant": "acme"}


def test_verify_ok_and_broken(fake, run_cli):
    fake.respond("GET", "/v1/evidence/verify", {"ok": True, "problems": []})
    result = run_cli("evidence", "verify")
    assert result.exit_code == 0 and "evidence intact" in result.stdout

    fake.respond("GET", "/v1/evidence/verify", {"ok": False, "problems": ["rec_9: chain broken (prev_hash mismatch)"]})
    result = run_cli("evidence", "verify")
    assert result.exit_code == 1
    assert "rec_9: chain broken" in result.stdout


def test_checkpoint_uses_responder(fake, run_cli):
    fake.respond("POST", "/v1/evidence/checkpoints", {"checkpoint_id": "cp_1", "count": 12, "head_hash": "sha256:ab", "signed_at": 1.0, "signature": "s", "public_key": "pk"})
    result = run_cli("evidence", "checkpoint")
    assert result.exit_code == 0
    assert "checkpoint cp_1" in result.stdout and "sha256:ab" in result.stdout
    assert fake.last("POST", "/v1/evidence/checkpoints").headers["authorization"] == "Bearer dev-responder"
