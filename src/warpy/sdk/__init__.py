"""warpy-sdk: what an agent runtime uses to work under a grant.

GovernedRun exchanges a task assertion (or a mandate) for a grant, calls tools
through the gateway, delegates to child runs with narrowed grants, and reports run
events. warpy.sdk.langgraph wraps this for LangGraph apps.
"""
