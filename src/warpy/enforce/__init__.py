"""warpy-enforce: the enforcement library used at every protected boundary.

Replica of authority state with a freshness lease, policy engines (local and Ranger
PDP), the decide() pipelines for tool calls and data reads, the durable local
evidence log and its exporter, and the MCP tool gateway. See docs/CONTRACTS.md
sections 5 and 6.
"""
