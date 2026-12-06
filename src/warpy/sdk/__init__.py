"""warpy-sdk: what an agent runtime uses to work under a grant.

GovernedRun exchanges a task assertion (or a mandate) for a grant, calls tools
through the gateway, delegates to child runs with narrowed grants, and reports run
events. warpy.sdk.langgraph wraps this for LangGraph apps.

    from warpy.sdk import GovernedRun
    run = GovernedRun.start(control_url, gateway_url, "acme", "dep-claims-assistant", key_pem, task_assertion)
    claim = run.call_tool("claims/get_claim", {"case_id": "C-184"})
    run.finish()
"""

from warpy.sdk.client import GovernedRun, GrantRequestFailed, ToolDenied, ToolError, actor_assertion

__all__ = ["GovernedRun", "GrantRequestFailed", "ToolDenied", "ToolError", "actor_assertion"]
