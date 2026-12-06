"""Reference agents driven by a fake GovernedRun (no network)."""

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from warpy.reference.claims.agents import ClaimsAssistant, run_nightly_quality, specialist_scope
from warpy.sdk import ToolDenied
from warpy.sdk.langgraph import checkpoint_config

CLAIM = {"case_id": "C-184", "claimant_name": "Ana Ruiz", "claimant_phone": "***0142", "claimant_email": "***",
         "policy_number": "POL-778120", "amount": 4820.0, "status": "open", "description": "Water damage."}


class FakeRun:
    def __init__(self, deployment_id: str, grant_id: str = "grt_1") -> None:
        self.deployment_id = deployment_id
        self.grant_id = grant_id
        self.run_id = "run_" + grant_id
        self.calls: list = []
        self.delegations: list = []
        self.revoked = False

    def call_tool(self, tool: str, args: dict, operation_id: str | None = None) -> dict:
        if self.revoked:
            raise ToolDenied("grant_inactive", "op_x", None, "revoked")
        self.calls.append((tool, args))
        if tool == "claims/get_claim":
            return {"structuredContent": {"claim": {**CLAIM, "case_id": args["case_id"]}}}
        if tool == "claims/read_documents":
            return {"structuredContent": {"documents": [{"attachment_id": "A-1", "filename": "invoice.txt", "content": "x"}]}}
        return {"structuredContent": {"message_id": "msg_1", **args}}

    def delegate(self, deployment_id: str, key_pem: str, scope=None) -> "FakeRun":
        child = FakeRun(deployment_id, grant_id="grt_child")
        self.delegations.append((deployment_id, scope))
        return child


def test_assistant_reads_delegates_summarizes_and_sends() -> None:
    run = FakeRun("dep-claims-assistant")
    assistant = ClaimsAssistant(run, "specialist-key")
    state = assistant.review("C-184")
    assert [tool for tool, _ in run.calls] == ["claims/get_claim", "claims/send_summary"]
    assert run.delegations == [("dep-doc-specialist", specialist_scope("C-184"))]
    child = assistant.children[0]
    assert child.calls == [("claims/read_documents", {"case_id": "C-184"})]
    assert "invoice.txt" in state["summary"] and "***0142" in state["summary"]
    _, send_args = run.calls[-1]
    assert send_args["recipient"] == "adjuster-inbox"


def test_queued_send_is_rechecked_when_resumed() -> None:
    run = FakeRun("dep-claims-assistant")
    graph = ClaimsAssistant(run, "k").graph(checkpointer=InMemorySaver(), pause_before_send=True)
    config = checkpoint_config(run, "C-185")
    graph.invoke({"case_id": "C-185"}, config)
    assert graph.get_state(config).next == ("send",)
    run.revoked = True
    with pytest.raises(ToolDenied):
        graph.invoke(None, config)


def test_nightly_report_fetches_each_sampled_case() -> None:
    run = FakeRun("dep-nightly-report")
    report = run_nightly_quality(run, ["C-184", "C-200"])
    assert [row["case_id"] for row in report] == ["C-184", "C-200"]
    assert set(report[0]) == {"case_id", "status", "amount", "claimant_name", "policy_number"}
