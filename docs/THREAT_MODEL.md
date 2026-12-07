# Warpy threat model

Scope: the warpy reference architecture (warpy-control, the tool gateway, the claims
data service, the runtime SDK and the CLI) as specified in docs/CONTRACTS.md. This is a
concise working model for v0.1; it will be revisited after the Phase 0 spikes and the
acceptance suite (WARPY_PLAN §9–10).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Protected data (claims rows, attachments) and tool side effects (e.g. sending a summary) | What an attacker ultimately wants |
| Warpy issuer signing key (ES256) | Mints grant tokens: total compromise of tool authority |
| Boundary signing keys | Mint operation credentials accepted by tool servers and the data service |
| Deployment keys (`private_key_jwt`) | Let a deployment obtain grants as itself |
| Business-system issuer keys | Bind a purpose and case to a person (task assertions) |
| Grant tree and revocation state (control DB, outbox) | Decides what is allowed *now* |
| Policy bundles (governance) | Standing rules, masks, high-risk list |
| Evidence (decision records, outcomes, checkpoints, checkpoint key) | Accountability and incident reconstruction |
| Operator tokens | Revoke, suspend, approve, change policy |

## 2. Actors and trust boundaries

```
 [Person] → [Business system] ──task assertion──┐
 [Agent runtime / deployment] ──actor assertion──┼──► [warpy-control] ◄── [Operators / CLI]
        │ grant token                            │        │ stream + lease, JWKS
        ▼                                        │        ▼
 [Tool gateway] ──operation credential──► [Tool server] ──► [Data service] ──► [Database]
```

| Boundary | Crossing | How it is authenticated |
|---|---|---|
| Runtime → control | token exchange | Deployment-signed actor assertion + business-signed task assertion (or a mandate) |
| Runtime → gateway | every tool call | Grant JWT, `aud=warpy-gateway`, verified against control's JWKS |
| Gateway → tool server → data service | every dispatch and read | Operation credential bound to one operation, audience and request digest, short-lived |
| Boundary ↔ control | change stream, acks, evidence | Boundary-signed assertions (`aud=warpy`, ≤300 s, unique `jti`) |
| Operator → control | admin API | Bearer operator token mapped to one role |

Untrusted by design: the model's output and prompts (a prompt can *request* a
purpose but never bind one), agent-supplied arguments, anything arriving over the network.

## 3. Threats, mitigations and residual risk

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Agent self-asserts a purpose or case ("I'm doing claim review on C-200") | Purposes are bound only by a trusted business system's signed task assertion; purpose lists its `trusted_issuers`; the grant's resources come from the assertion | A compromised business system can vouch for anything within its purposes |
| T2 | Shared deployment lets one user ride another's authority | One grant per run; grant scope keyed by the presented grant; data boundary decides with ONLY the grant in the credential | Runtimes that cannot isolate sub-agents are attributed at host level (PRD allows) |
| T3 | Delegation escalates scope | `narrow()` / `subset_problems`: child ⊆ parent on tools, resources, recipients, depth, lifetime; caps on depth, children and tree size; every ancestor is re-checked on each call | Bugs in narrowing logic (mitigated by property tests in `tests/core`) |
| T4 | Revoked grant keeps working (stale cache, queued work) | One-transaction cascade; ordered SSE stream; replicas deny with `stale_authority` when the lease (10 s) lapses; queued work is decided at execution; acks measured (`warpy acks`) | In-flight calls already dispatched may complete; cancellation is best effort and recorded separately |
| T5 | Tool call allowed, then the tool reads more than approved | Data boundary re-derives the allowed read from the tool's manifest and canonical arguments (`read_mismatch`), checks scope and dataset deny-lists, applies row filters and masks in SQL | Tool servers that bypass the data service (direct DB access) are outside enforcement and must show as `unknown` coverage |
| T6 | Replay of tokens or assertions | Short lifetimes; assertion `jti` reuse rejected; operation credential `jti` = operation ID, ≤60 s, audience-bound; gateway idempotency by operation ID | Replay within the lifetime against a boundary that does not track `jti` (operation credentials are single-operation by digest) |
| T7 | Argument tampering between decision and dispatch | Canonical arguments (RFC 8785) hashed into the request digest, bound into the operation credential; high-risk approvals bound to `op_hash` | — |
| T8 | Control plane or policy engine unavailable | Fail closed everywhere: no fresh verdict → deny; evidence write failure → `evidence_unavailable`, no dispatch | Availability: an outage blocks governed work (by design) |
| T9 | Evidence tampering or deletion | Per-boundary hash chains, store chain, signed Ed25519 checkpoints, `warpy evidence verify`, read access logged, ingest is idempotent | An attacker with DB write access AND the checkpoint key can rewrite history after the last externally stored checkpoint |
| T10 | Cross-tenant access | Every query filters by tenant; every chain check compares tenants; cross-tenant delegation rejected | Misconfiguration of shared infrastructure (e.g. one DB) without RLS in v0.1's SQLite mode |
| T11 | Malicious or careless operator | Roles (author ≠ approver enforced; responder separate); bundle history; rollback never restores grants | A single person holding several role tokens defeats separation; tokens are bearer secrets |
| T12 | Old shared credential keeps a back door open | Route inventory with honest coverage; `warpy cutover verify` probes every enumerated route and fails closed | Routes nobody enumerated (discovery is not exhaustive) |
| T13 | Unattributed agents | Sightings for missing or invalid tokens; idle deployment detection | Activity that never touches a managed boundary is invisible |
| T14 | Key theft | Dev keys are in-memory and regenerated at start; no secrets in git; tokens never logged (only `jti` / grant ID) | Production key custody (KMS / Vault Transit) is not implemented in v0.1 |
| T15 | CLI leaks tokens | Tokens are sent only as `Authorization` headers to the configured control URL; tracebacks never show local variables; errors never echo the token | Tokens in shell history or environment variables are the operator's responsibility |

## 4. Out of scope (from the PRD)

> **Approved scope update (`docs/CONTRACTS.md §9.1`):** Deterministic runtime
> behavior controls (per-run/workflow/tool/operation/mandate budgets, `active_hours_utc`
> schedule windows, automatic boundary-local containment, and control-plane mandate
> escalation) and offline statistical baseline alerting/deviation detection
> (`docs/CONTRACTS.md §9`) are now in scope. Full behavior-control threat rows will be
> added in Phase 3 (Ticket `3K`, `docs/BEHAVIOR_IMPLEMENTATION_PLAN.md`).

- Prompt-injection detection and LLM/content inspection.
- ML/classifier-based behavioral scoring.
- Exhaustive discovery of every agent and route.
- Attribution behind indistinguishable shared credentials (warpy marks such routes
  `unknown` and helps retire them; it cannot attribute them).
- Guaranteed cancellation of external actions that already committed.

## 5. Assumptions

- The business system correctly authenticates people and checks case assignment
  before signing a task assertion.
- Clocks are roughly synchronised (boundaries report `clock_offset_ms` on ack).
- Tool servers and the data service are deployed so that the governed route is the
  only route to the data (verified with `warpy routes map` and `warpy cutover verify`).
- TLS protects every network hop in production (the local stack uses plain HTTP on
  loopback).
