# ADR 004: Tool gateway: a lean warpy MCP gateway first

Status: accepted for v1; ContextForge plugin deferred

## Context

The PRD ships one gateway enforcement adapter, not a gateway product. The plan
(D5) preferred a plugin for IBM ContextForge, provided it can block before
dispatch, inject a per-call downstream credential and observe the result
(spike S3). Building on ContextForge first would make the reference stack
depend on a large external system before the enforcement logic itself is proven.

## Decision

- v1 ships a **lean warpy MCP gateway** (`warpy.enforce.gateway`): MCP over HTTP
  (`POST /mcp/{server}`, JSON-RPC 2.0), running the decision pipeline of
  CONTRACTS §5 in order, writing the decision durably before dispatch.
- All decision logic lives in the gateway-agnostic `warpy.enforce` library so
  later adapters (ContextForge plugin, Envoy `ext_authz`, agentgateway) reuse it.
- **The operation credential is minted by the gateway itself**, signed with the
  gateway's boundary key (`kid` = boundary ID, verified via
  `GET /v1/boundaries/jwks`). It binds the exact tool, canonical arguments,
  resource, recipient, grant and policy version, lives at most 60 s, and is
  capped by the grant chain's earliest expiry. The hot path therefore does not
  call warpy-control; it depends only on the local replica and its lease
  (ADR 002).

## Consequences

- The reference stack runs in one Python process; nothing external is needed
  to demonstrate enforcement.
- Downstream services trust a gateway key, so the boundary registry is
  security-critical: registering a boundary is an operator action, and the
  data service accepts only registered gateway issuers.
- The ContextForge plugin is follow-up work and must pass the same gateway
  test suite before it is supported.
