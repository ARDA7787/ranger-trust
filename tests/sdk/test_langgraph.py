"""warpy.sdk.langgraph: governed tools and grant-bound checkpoints, with a fake run."""

from typing import TypedDict

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

from warpy.sdk import ToolDenied
from warpy.sdk.langgraph import checkpoint_config, governed_tool


class FakeRun:
    """Stands in for GovernedRun: records calls; denies once ``revoked`` is set."""

    def __init__(self, grant_id: str) -> None:
        self.grant_id = grant_id
        self.run_id = "run_" + grant_id
        self.calls: list[tuple[str, dict]] = []
        self.revoked = False

    def list_tools(self, server: str) -> list[dict]:
        schema = {"type": "object", "properties": {"case_id": {"type": "string"}}, "required": ["case_id"]}
        return [{"name": "get_claim", "description": "Read one claim record.", "inputSchema": schema}]

    def call_tool(self, tool: str, args: dict, operation_id: str | None = None) -> dict:
        if self.revoked:
            raise ToolDenied("grant_inactive", "op_1", None, "grant revoked")
        self.calls.append((tool, args))
        return {"structuredContent": {"case_id": args.get("case_id")}}


def test_governed_tool_calls_through_the_run_with_manifest_schema() -> None:
    run = FakeRun("grt_a")
    tool = governed_tool(run, "claims/get_claim")
    assert tool.name == "get_claim"
    assert tool.description == "Read one claim record."
    assert "case_id" in tool.args
    assert tool.invoke({"case_id": "C-184"}) == {"structuredContent": {"case_id": "C-184"}}
    assert run.calls == [("claims/get_claim", {"case_id": "C-184"})]


def test_governed_tool_falls_back_to_open_schema_for_unlisted_tool() -> None:
    run = FakeRun("grt_a")
    tool = governed_tool(run, "claims/export_case")
    assert tool.description == "Governed tool claims/export_case"
    tool.invoke({"case_id": "C-1", "recipient": "x"})
    assert run.calls == [("claims/export_case", {"case_id": "C-1", "recipient": "x"})]


def test_governed_tool_propagates_denies() -> None:
    run = FakeRun("grt_a")
    run.revoked = True
    with pytest.raises(ToolDenied):
        governed_tool(run, "claims/get_claim").invoke({"case_id": "C-184"})


class State(TypedDict, total=False):
    case_id: str
    claim: dict
    sent: bool


def _graph(run: FakeRun):
    def fetch(state: State) -> State:
        return {"claim": run.call_tool("claims/get_claim", {"case_id": state["case_id"]})}

    def send(state: State) -> State:
        run.call_tool("claims/send_summary", {"case_id": state["case_id"]})
        return {"sent": True}

    builder = StateGraph(State)
    builder.add_node("fetch", fetch)
    builder.add_node("send", send)
    builder.add_edge(START, "fetch")
    builder.add_edge("fetch", "send")
    builder.add_edge("send", END)
    return builder


def test_checkpoint_thread_is_bound_to_the_grant() -> None:
    config = checkpoint_config(FakeRun("grt_a"), "case-C-184")
    assert config["configurable"]["thread_id"] == "warpy:grt_a:case-C-184"
    assert config["configurable"]["warpy_grant_id"] == "grt_a"


def test_other_grant_cannot_resume_the_checkpoint() -> None:
    saver = InMemorySaver()
    run_a, run_b = FakeRun("grt_a"), FakeRun("grt_b")
    graph_a = _graph(run_a).compile(checkpointer=saver, interrupt_before=["send"])
    graph_a.invoke({"case_id": "C-184"}, checkpoint_config(run_a, "t1"))
    graph_b = _graph(run_b).compile(checkpointer=saver, interrupt_before=["send"])
    # Same app thread ID, different grant: no state to resume.
    assert graph_b.get_state(checkpoint_config(run_b, "t1")).values == {}
    assert graph_a.get_state(checkpoint_config(run_a, "t1")).values["claim"]


def test_resumed_tool_call_is_reauthorized() -> None:
    run = FakeRun("grt_a")
    graph = _graph(run).compile(checkpointer=InMemorySaver(), interrupt_before=["send"])
    config = checkpoint_config(run, "t1")
    graph.invoke({"case_id": "C-184"}, config)
    run.revoked = True  # revoked while the work was queued
    with pytest.raises(ToolDenied):
        graph.invoke(None, config)
