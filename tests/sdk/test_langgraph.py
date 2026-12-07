"""warpy.sdk.langgraph: governed tools and grant-bound checkpoints, with a fake run."""

from typing import TypedDict

import pytest
from langgraph._internal._retry import default_retry_on
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import RetryPolicy

from warpy.sdk import ToolDenied, ToolError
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


def test_default_retry_on_treats_tool_denied_and_tool_error_as_retryable() -> None:
    # ToolDenied subclasses ToolError(Exception), which is absent from default_retry_on's non-retryable tuple.
    assert default_retry_on(ToolDenied("behavior_limit", "op_1", None, "limit")) is True
    assert default_retry_on(ToolError("upstream failure")) is True


def test_compiled_graph_retry_policy_characterization() -> None:
    def run_attempts(retry_policy: RetryPolicy | None) -> int:
        attempts = 0

        def call_node(state: State) -> State:
            nonlocal attempts
            attempts += 1
            raise ToolDenied("behavior_limit", f"op_{attempts}", None, "limit reached")

        builder = StateGraph(State)
        builder.add_node("call", call_node, retry_policy=retry_policy)
        builder.add_edge(START, "call")
        builder.add_edge("call", END)
        with pytest.raises(ToolDenied, match="behavior_limit"):
            builder.compile().invoke({"case_id": "C-184"})
        return attempts

    assert run_attempts(None) == 1
    assert run_attempts(RetryPolicy(initial_interval=0.0, max_attempts=3, jitter=False)) == 3
    assert (
        run_attempts(
            RetryPolicy(
                initial_interval=0.0,
                max_attempts=3,
                jitter=False,
                retry_on=lambda exc: not isinstance(exc, ToolDenied) and default_retry_on(exc),
            )
        )
        == 1
    )


def test_resuming_after_tool_denied_exception_rechecks_failed_node() -> None:
    run = FakeRun("grt_a")
    fetch_attempts = 0
    send_attempts = 0

    def fetch(state: State) -> State:
        nonlocal fetch_attempts
        fetch_attempts += 1
        claim = run.call_tool("claims/get_claim", {"case_id": state["case_id"]})
        run.revoked = True
        return {"claim": claim}

    def send(state: State) -> State:
        nonlocal send_attempts
        send_attempts += 1
        run.call_tool("claims/send_summary", {"case_id": state["case_id"]})
        return {"sent": True}

    builder = StateGraph(State)
    builder.add_node("fetch", fetch)
    builder.add_node("send", send)
    builder.add_edge(START, "fetch")
    builder.add_edge("fetch", "send")
    builder.add_edge("send", END)

    graph = builder.compile(checkpointer=InMemorySaver())
    config = checkpoint_config(run, "t-exc")
    with pytest.raises(ToolDenied):
        graph.invoke({"case_id": "C-184"}, config)
    assert graph.get_state(config).next == ("send",)
    with pytest.raises(ToolDenied):
        graph.invoke(None, config)
    assert fetch_attempts == 1
    assert send_attempts == 2
    assert run.calls == [("claims/get_claim", {"case_id": "C-184"})]
