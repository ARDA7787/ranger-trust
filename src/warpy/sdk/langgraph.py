"""LangGraph / LangChain adapter for GovernedRun.

Two helpers, both small on purpose:

``governed_tool(run, "claims/get_claim")``
    A LangChain StructuredTool whose every invocation goes through the warpy
    gateway with the run's grant. Nothing is cached: the gateway decides each
    call at execution time, so a revoked grant stops the very next call.

``checkpoint_config(run, thread_id)``
    A LangGraph config whose ``thread_id`` is namespaced by the grant. Why: a
    checkpointer (memory, SQLite, Postgres) keyed only by the app's thread ID would
    let a new run pick up state that was produced under someone else's (or a
    revoked) grant. With the grant in the key, a resumed checkpoint can only be
    continued by the same grant, and since tools still call the gateway, every
    resumed tool call is re-authorized there.

Example::

    run = GovernedRun.start(...)
    tools = [governed_tool(run, "claims/get_claim"), governed_tool(run, "claims/send_summary")]
    graph = build_graph(tools).compile(checkpointer=InMemorySaver())
    graph.invoke({"case_id": "C-184"}, checkpoint_config(run, "case-C-184"))
"""

from langchain_core.tools import StructuredTool

from warpy.sdk.client import GovernedRun

# Used when the gateway does not list the tool for this grant: the call will be
# decided (and most likely denied) by the gateway anyway.
OPEN_SCHEMA = {"type": "object", "properties": {}, "additionalProperties": True}


def governed_tool(
    run: GovernedRun, tool: str, description: str | None = None, args_schema: dict | None = None
) -> StructuredTool:
    """Wrap ``"server/tool"`` as a LangChain tool that calls through the gateway.

    ``args_schema`` (JSON Schema) defaults to the tool's ``inputSchema`` from the
    gateway's ``tools/list``, so the LLM sees the connector manifest's arguments.
    Denies raise ``ToolDenied``.
    """
    server, _, name = tool.partition("/")
    if args_schema is None or description is None:
        listed = next((t for t in run.list_tools(server) if t.get("name") == name), {})
        args_schema = args_schema or listed.get("inputSchema") or OPEN_SCHEMA
        description = description or listed.get("description") or f"Governed tool {tool}"

    def call(**arguments) -> dict:
        return run.call_tool(tool, arguments)

    # Tool names may not contain "/" for most LLM APIs, so expose the bare name.
    return StructuredTool.from_function(func=call, name=name, description=description, args_schema=args_schema)


def checkpoint_config(run: GovernedRun, thread_id: str) -> dict:
    """LangGraph config binding the checkpoint thread to this run's grant."""
    return {
        "configurable": {
            "thread_id": f"warpy:{run.grant_id}:{thread_id}",
            "warpy_grant_id": run.grant_id,
            "warpy_run_id": run.run_id,
        }
    }
