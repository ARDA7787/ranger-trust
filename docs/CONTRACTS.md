# Warpy contracts

This file is the single source of truth for how warpy's components talk to each
other. Agents build their parts **in parallel** against this document, so:

- Implement exactly what is written here. If something is missing or wrong,
  do not invent a private variant: note it in your final report (or a
  `CONTRACT CHANGE REQUEST` section in your PR) and the lead updates this file.
- The Python types named here live in `src/warpy/core/` and are already written.
  Import them; do not redefine them.

Design background: `WARPY_PLAN.md`. Team rules: `AGENTS.md`.

---

## 1. Processes, ports and IDs (local reference stack)

`warpy up` starts the Python components (one uvicorn server per component, each
in its own thread) and connects to configured Ranger Admin, Ranger PDP,
PostgreSQL, and Trino services. The acceptance suite uses the same entry points
and runs in GitHub Actions. A missing or unverified Ranger dependency leaves
affected protected routes unavailable.

| Component | Default port | Boundary / issuer ID | Module |
|---|---|---|---|
| warpy-control | 8700 | issuer `warpy-control` | `warpy.control.app:create_app` |
| Tool gateway (MCP) | 8701 | boundary `gateway-1` | `warpy.enforce.gateway:create_gateway_app` |
| Claims MCP tool server | 8702 | audience `claims-mcp` | `warpy.reference.claims.mcp_server:create_app` |
| Claims data service (data boundary) | 8703 | boundary `claims-data-1`, audience `claims-data` | `warpy.reference.claims.data_service:create_app` |
| Claims business system | 8704 | issuer `claims-system` | `warpy.reference.claims.business:create_app` |

PostgreSQL stores control state, read bindings, and the claims queried through
Trino. The git-ignored `.warpy/` directory stores the two boundary evidence logs
and the local claims application fixture. Dev app keys are generated at startup.
Trino uses the configured dedicated signing key and trusted TLS certificate.

### Reference scenario seed (tenant `acme`)

| Kind | IDs |
|---|---|
| People | `maya` (groups `claims-adjusters`), `dev` (`claims-adjusters`), `sam` (`claims-quality`, sponsor of the mandate) |
| Agents → version → deployment | `claims-assistant` → `claims-assistant@1` → `dep-claims-assistant` (Maya, Dev, and the nightly job); `doc-specialist` → `doc-specialist@1` → `dep-doc-specialist` |
| Purposes | `claim-review@3` (issuer `claims-system`), `quality-sampling@1` (issuers `claims-system`, `warpy-mandates`) |
| Mandate | `mdt-nightly-quality` (sponsor `sam`, deployment `dep-claims-assistant`) |
| Cases | `C-184`, `C-185` assigned to Maya; `C-200` assigned to Dev; `C-201` unassigned |
| Second tenant | `globex` with person `gina` and deployment `dep-globex-bot` (for cross-tenant tests) |

Governance for `acme`: `src/warpy/reference/claims/governance.yaml`.

---

## 2. Who authenticates how

| Caller → callee | Credential |
|---|---|
| Operator / CLI → control | `Authorization: Bearer <operator token>`. Control maps token → `{name, role}`. Roles: `author` (propose bundles), `approver` (approve bundles and high-risk operations), `responder` (revoke, suspend, SCIM), `viewer` (read). Local dev tokens: `dev-author` (alice, author), `dev-approver` (bob, approver), `dev-responder` (rita, responder), `dev-viewer` (vic, viewer), `dev-claims-system` (claims-system, responder: lets the claims app withdraw a user's own grants). Every write role can also read. |
| Deployment → control | RFC 8693 `actor_token` = `ActorAssertion` JWT (`typ warpy-actor+jwt`), signed with the deployment's key. The public JWK is registered with the deployment. Also used as `Authorization: Bearer` for `POST /v1/runtime-events`. |
| Boundary → control | `Authorization: Bearer <BoundaryAssertion JWT>` (`typ warpy-boundary+jwt`), signed with the boundary's key (JWK registered via `POST /v1/boundaries`). |
| Business system → control | `TaskAssertion` JWT (`typ warpy-task+jwt`) as RFC 8693 `subject_token`; verified with the issuer JWKS registered via `POST /v1/issuers`. |
| Agent run → gateway | `Authorization: Bearer <grant token>` (`typ warpy-grant+jwt`, `aud warpy-gateway`), verified with control's `GET /.well-known/jwks.json`. |
| Gateway → tool server → data service | `Authorization: Bearer <operation credential>` (`typ warpy-op+jwt`), signed by the gateway's boundary key, verified with control's `GET /v1/boundaries/jwks` (kid = boundary ID). |
| Data service → Trino | A short-lived signed JWT with a dedicated issuer and audience. Trino verifies the issuer and audience and maps its subject to the same effective Ranger user for that read. |

All assertions sent to control use `aud = "warpy"` and live at most 300 s.
Control rejects a reused assertion `jti` (replay).

---

## 3. Token exchange — `POST /oauth/token`

Form-encoded (RFC 8693). Common fields:

```
grant_type         = urn:ietf:params:oauth:grant-type:token-exchange
subject_token      = <see below>
subject_token_type = urn:warpy:token-type:task-assertion | urn:warpy:token-type:mandate | urn:warpy:token-type:grant
actor_token        = <ActorAssertion JWT of the deployment that will hold the grant>
actor_token_type   = urn:ietf:params:oauth:token-type:jwt
scope              = (optional) JSON-encoded Scope: ask for LESS than you are entitled to
run_id             = (optional) bind to this existing, unbound run of the actor deployment
```

Success `200`:

```json
{"access_token": "<grant JWT>", "issued_token_type": "urn:warpy:token-type:grant",
 "token_type": "Bearer", "expires_in": 3600, "grant_id": "grt_...", "run_id": "run_..."}
```

Errors `400`: `{"error": "invalid_request|invalid_grant|unauthorized_client|invalid_scope", "error_description": "..."}`.
Which code: actor/deployment problems, a delegation the policy forbids, or a mandate
held by another deployment → `unauthorized_client`; run binding problems →
`invalid_request`; scope problems → `invalid_scope`; everything else (including the
depth, children, schedule, and cumulative workflow children caps) → `invalid_grant`.
Qualifying domain denials (`ExchangeError`) commit strike counters, internal exchange
anomalies (`boundary_id="control"`), run suspension, and mandate escalation inside
`Store.write()` before returning `400`; these committed writes are never rolled back
when translating `ExchangeError` into the OAuth error response (see [§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3)).

Every assertion (actor, boundary, task) must carry a fresh `jti`; a reused one is
rejected (`invalid_grant` here, `401` on the other endpoints).

### 3a. Root grant from a task assertion (`...:task-assertion`)

1. Verify the actor assertion; the deployment exists, is `active`, and is in the assertion's tenant.
2. Verify the task assertion: issuer registered for that tenant, signature, `aud`, `exp`, `jti` unused.
3. The purpose (from the active bundle) has that name and version, is `active`, and lists the issuer in `trusted_issuers`.
4. The subject principal is `active` in the tenant.
5. Entitled scope: `tools = purpose.tools`, `resources = assertion.resources`,
   `recipients = purpose.destinations` (if `assertion.recipients` is set: only those
   of them the purpose allows, plus `agent`), `can_delegate = true` only if a
   `delegate` policy exists for this deployment, `max_depth = grant_defaults.max_depth`,
   `max_children = grant_defaults.max_children`. A requested `scope` must pass
   `subset_problems(entitled, requested)`.
6. Create a new run (or bind `run_id`). **One grant per run**: a run that already
   holds a grant is rejected. This is what stops two callers pooling grants.
7. `expires_at = now + grant_defaults.ttl_seconds`.
8. In ONE database transaction: insert run + grant, append outbox events `run.updated`, `grant.issued`.

### 3b. Root grant under a mandate (`...:mandate`)

`subject_token` is the mandate ID. The actor deployment must equal `mandate.deployment`,
the mandate must be `active`, its purpose `active` and trusting `warpy-mandates`.
If `active_hours_utc` applies to the mandate or purpose ([§9.2](#92-policy-schema-defaults-and-override-resolution-phases-1-2)), `now` must fall
within the intersected UTC half-open window; an out-of-window exchange fails with
`invalid_grant`, creates **0** runs and **0** grants, and adds **0** strikes.
Scope = `mandate.scope` (optionally narrowed). `sub = "mandate:<id>"`, `mandate_id` set,
`expires_at = min(review_at, now + mandate_ttl_seconds)`.

### 3c. Delegation: child grant (`...:grant`)

`subject_token` is the parent's grant JWT; `actor_token` is the CHILD deployment's assertion.

1. Parent token valid; parent chain usable (`AuthorityState.chain_problems` semantics); same tenant as the child deployment (cross-tenant → `invalid_grant`).
2. Ranger PDP allows delegation: `AccessRequest(service="agent-tools", user=<parent deployment>, resource={"tenant": t, "server": "*", "tool": "*"}, access="delegate", context={"target_deployment": <child deployment>})`, returning a typed `AccessResult.origin` ([§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3)). An unavailable or unverified PDP decision is a denial. The bundle's declaration of delegation capability is a scope hint; Ranger decides the exact handoff.
3. Caps: child depth ≤ `grant_defaults.max_depth`; parent's active children < `parent.scope.max_children`; active grants in the root's tree < `grant_defaults.max_active_descendants`; cumulative issued child grants under `(tenant, root_grant_id)` including expired or revoked children < effective `children_per_workflow` (default `20`, `invalid_grant`; [§9.3](#93-accounting-keys-rolling-windows-and-budget-consumption-phases-1-2)).
4. `child.scope = narrow(parent.scope, requested)`; `expires_at = min(parent.expires_at, now + ttl_seconds)`.
5. New child run with `parent_run_id = parent.run_id`. Token `act = {sub: child_dep, run: child_run, act: <parent token act>}`.

Qualifying denials against an authenticated parent grant/actor (cross-tenant,
`invalid_scope`, delegation caps including `children_per_workflow`, and explicit Ranger
refusal `origin in {"policy_denied", "deployment_denied"}`) attribute strikes to the
authenticated **parent's `run_id`** and commit inside `Store.write()` (suspending the
parent run and escalating its mandate if applicable) before returning OAuth `400`
([§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3), [§9.7](#97-anomaly-reporting-api--control-escalation-phases-2-3)).

---

## 4. warpy-control REST API

JSON in and out. `Auth` column: `op:<role>` operator token with at least that role, `boundary`, `actor`, `none`.

A tenant must be created (`POST /v1/tenants`) before anything refers to it (`404` otherwise).
Object IDs (principals, deployments, runs, grants, mandates) are globally unique.
A `started` runtime event for an unknown `run_id` registers an unbound run for the
calling deployment (so it can be bound in a later token exchange via `run_id`).

### Registry and catalog

| Method + path | Auth | Body → response |
|---|---|---|
| `GET /.well-known/jwks.json` | none | warpy issuer JWKS |
| `GET /healthz` | none | `{"ok": true, "head_seq": N}` |
| `POST /v1/tenants` | op:responder | `{"id"}` |
| `POST /v1/principals` | op:responder | `{"id", "tenant", "kind": "person|workload", "groups": [], "status": "active"}` → event `principal.updated` |
| `GET /v1/principals?tenant=` | op:viewer | list |
| `POST /v1/agents` | op:responder | `{"id", "tenant", "name", "owner"}` (definition) |
| `POST /v1/agents/{id}/versions` | op:responder | `{"id", "digest"}` |
| `POST /v1/deployments` | op:responder | `{"id", "tenant", "agent_id", "version_id", "jwk"}` → event `deployment.updated` |
| `GET /v1/deployments?tenant=` | op:viewer | list incl. `status`, `last_seen`, `active_runs`, `idle` |
| `POST /v1/deployments/{id}/suspend` · `/resume` | op:responder | → `deployment.updated`; suspend also suspends its active runs (`run.updated` each) |
| `GET /v1/runs?tenant=&deployment_id=` | op:viewer | list |
| `POST /v1/runs/{id}/suspend` | op:responder | → `run.updated` |
| `POST /v1/runtime-events` | actor | `{"run_id", "type": "started|finished|resumed|checkpoint", "detail": {}}`; `finished` → `run.updated` |
| `POST /v1/issuers` | op:responder | `{"id", "tenant", "jwks"}` trusted business-system issuer |
| `POST /v1/boundaries` | op:responder | `{"id", "kind": "gateway|data", "jwk"}` |
| `GET /v1/boundaries` | op:viewer | each: `id`, `kind`, `last_ack_seq`, `last_ack_at`, `policy_versions`, `lease_until` |
| `GET /v1/boundaries/jwks` | none | JWKS of all registered boundary keys (kid = boundary ID) |

### Grants, approvals, revocation

| Method + path | Auth | Body → response |
|---|---|---|
| `GET /v1/grants?tenant=&subject=&status=&deployment_id=` | op:viewer | list of `GrantState` |
| `GET /v1/grants/{id}` | op:viewer | `GrantState` |
| `GET /v1/grants/{id}/tree` | op:viewer | `{"grant": GrantState, "children": [tree...]}` |
| `GET /v1/grants/{id}/preview-revoke` | op:viewer | `{"grants": [ids], "runs": [ids], "deployments": [ids], "subjects": [ids]}`, nothing changes |
| `POST /v1/grants/{id}/revoke` | op:responder | `{"reason"}` → `{"revocation_id", "seq", "committed_at", "grant_ids": [...]}` |
| `POST /v1/subjects/{principal_id}/revoke` | op:responder | `{"reason", "purpose": optional, "resource": optional}`: revoke that person's matching root grants (and their trees) |
| `POST /v1/mandates/{id}/suspend` · `/resume` | op:responder | → `mandate.updated`; suspend also revokes the mandate's grants |
| `POST /v1/approvals` | op:approver | `{"tenant", "op_hash", "ttl_seconds": 600}` → event `approval.granted` |
| `GET /v1/revocations/{id}` | op:viewer | `{"revocation_id", "seq", "committed_at", "grant_ids", "boundaries": [{"boundary_id", "acked": bool, "acked_at", "latency_ms"}]}` |

Revocation: ONE transaction marks the grant and every descendant `revoked`
(recursive CTE on `parent_id`) and appends a `grant.revoked` event. Commit time =
durable acceptance time (`committed_at`). Revocations are tombstones: nothing
ever sets a revoked grant back to `active`.

### Policy bundles

| Method + path | Auth | Body → response |
|---|---|---|
| `POST /v1/policy-bundles` | op:author | `{"bundle": PolicyBundle}` → `{"version", "status": "proposed", "author"}` |
| `POST /v1/policy-bundles/{tenant}/{version}/approve` | op:approver | approver ≠ author, else `403`. Records approval for publication. |
| `POST /v1/policy-bundles/{tenant}/pause` | op:approver | Withdraws the tenant's active bundle and emits `policy.paused` before replacing policies at Ranger. |
| `POST /v1/policy-bundles/{tenant}/{version}/activate` | op:approver | `{"ranger_policy_versions": {"<policy ID>": <revision>}}` recorded after live verification. Activates the approved bundle, upserts purposes and mandates, revokes grants bound to retired purposes, then emits `policy.activated`. |
| `GET /v1/policy-bundles/{tenant}/{version}/bundle` | op:viewer | The bundle requested for Ranger publication. |
| `GET /v1/policy-bundles/{tenant}/active` | op:viewer | the active `PolicyBundle` |
| `GET /v1/policy-bundles/{tenant}` | op:viewer | history: version, status, author, approver, times |
| `POST /v1/policy-bundles/{tenant}/{version}/rollback` | op:approver | Prepares an older approved bundle for Ranger publication and activation. Grant revocations remain in force. |

The publisher pauses the tenant, waits for the enforcing boundaries to observe
the pause or expire their leases, then applies the approved bundle. It checks
Ranger Admin drift and the loaded revision via PDP and Trino before activation.
The installed Ranger policy versions are kept separately from the content digest.

### Change stream (boundaries)

| Method + path | Auth | Response |
|---|---|---|
| `GET /v1/snapshot` | boundary | `{"seq", "time", "state": AuthorityState}`: exactly the result of applying events 1..seq |
| `GET /v1/changes?since=N&limit=1000` | boundary | `{"events": [Event], "head_seq", "time"}` |
| `GET /v1/stream?since=N` | boundary | Server-Sent Events, see below |
| `POST /v1/boundaries/{id}/ack` | boundary | `{"seq", "policy_versions": {"acme": "v"}, "lease_until", "clock_offset_ms"}` |

SSE format. All events with `seq > since` first, then live events, plus a
heartbeat every second:

```
event: change
data: {"seq": 41, "tenant": "acme", "type": "grant.revoked", "at": 1764800000.12, "data": {...}}

event: heartbeat
data: {"head_seq": 41, "time": 1764800001.0}
```

**Lease rule (replica side):** renew a monotonic deadline only from a fresh
heartbeat at the replica's applied position. Account for heartbeat age within the
lease duration (default 10 s). An expired deadline denies with `stale_authority`.
Keep the wall-clock `lease_until` for operator evidence.
On reconnect resume with `since = applied seq`. A snapshot with
`seq` below the applied `seq` is ignored.

### Evidence

| Method + path | Auth | Body → response |
|---|---|---|
| `POST /v1/evidence/records` | boundary | `{"records": [DecisionRecord]}` → `{"accepted": n}`; idempotent by `record_id` |
| `POST /v1/evidence/outcomes` | boundary | `{"outcomes": [Outcome]}` → `{"accepted": n}`; idempotent by `outcome_id` |
| `GET /v1/evidence/records?tenant=&grant_id=&verdict=&boundary=&since=&limit=` | op:viewer | list |
| `GET /v1/evidence/trace/{operation_id}` | op:viewer | see below |
| `POST /v1/evidence/checkpoints` | op:responder | no body → `{"checkpoint_id", "count", "head_hash", "signed_at", "signature", "public_key"}`. Global (covers all tenants). Ed25519 over the RFC 8785 JSON of `{checkpoint_id, count, head_hash, signed_at}`; `signature` base64, `public_key` PEM |
| `GET /v1/evidence/access-log` | op:viewer | who read which evidence, when |
| `GET /v1/evidence/verify?tenant=` | op:viewer | `{"ok", "problems": [...]}`: per-boundary chains + store chain + checkpoints |
| `GET /v1/evidence/export?tenant=` | op:viewer | `{"tenant", "exported_at", "records", "outcomes", "checkpoints", "public_key"}` |

Every evidence read is written to an access log (who, what, when).

Trace response (works for a tool operation ID or a read operation ID):

```json
{"operation_id": "op_...", "decisions": [DecisionRecord], "outcomes": [Outcome],
 "reads": [ {trace of each data read whose parent_operation_id is this op} ],
 "missing": ["no receipt for op_... (dispatched, never confirmed)"]}
```

`missing` lists every allowed operation without a `confirmed`/`failed`/`outcome_unknown` outcome.

### Discovery and coverage

| Method + path | Auth | Body |
|---|---|---|
| `POST /v1/sightings` | boundary | `{"tenant", "source", "kind", "detail"}`: activity that cannot be attributed (e.g. call with no or invalid token) |
| `GET /v1/sightings?tenant=` | op:viewer | list |
| `POST /v1/routes` | op:responder | `{"id", "tenant", "kind": "gateway\|direct\|queue\|job", "target", "credential", "coverage": "enforced\|observable\|unknown", "evidence"}` |
| `GET /v1/routes?tenant=` | op:viewer | list |

### Behavior and anomalies

| Method + path | Auth | Body → response |
|---|---|---|
| `POST /v1/anomalies` | boundary | `AnomalyReport` → `{"anomaly_id", "accepted": true, "duplicate": bool, "action_taken": "flagged\|run_suspended\|mandate_suspended\|none", "run_status", "mandate_status", "revocation_id", "committed_at"}` (`200` on new or identical retry; `403` on spoofed sender or forged grant/run/workflow/tenant relationship; `409` on reused `anomaly_id` with changed payload; see [§9.7](#97-anomaly-reporting-api--control-escalation-phases-2-3)) |
| `GET /v1/anomalies?tenant=&run_id=&mandate_id=&action=&limit=` | op:viewer | list of `AnomalyRecord` explicitly filtered by `tenant`, ordered by `(committed_at, anomaly_id)` ([§9.7](#97-anomaly-reporting-api--control-escalation-phases-2-3)) |

### SCIM (deprovisioning)

| Method + path | Auth | Body |
|---|---|---|
| `POST /scim/v2/Users` | op:responder | `{"userName", "active", "groups": [{"value": "claims-adjusters"}], "urn:warpy:tenant": "acme"}` |
| `PATCH /scim/v2/Users/{id}` | op:responder | SCIM PatchOp, e.g. `{"Operations": [{"op": "replace", "path": "active", "value": false}]}` |

Setting `active=false`: `principal.updated` (status `disabled`) AND revoke every
active grant whose root subject is that person (cascading), in one transaction.

---

## 5. Tool gateway — MCP over HTTP

`POST /mcp/{server}`, JSON-RPC 2.0, response `200` with `application/json`
(JSON-RPC errors go in the body). Header `Authorization: Bearer <grant token>`.

| Method | Behaviour |
|---|---|
| `initialize` | `{"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "warpy-gateway", "version": "0.1.0"}}` |
| `tools/list` | Tools of `{server}` in the token tenant's active bundle that the grant scope covers: `[{"name", "description", "inputSchema"}]` |
| `tools/call` | `{"name": "get_claim", "arguments": {...}, "_meta": {"warpy/operation_id": "op_..."}}` (operation ID optional: client-chosen ID = idempotency key for retries) |
| `GET /healthz` | `{"ok", "seq", "lease_until", "fresh", "policy_versions", "mode"}` |

Allowed call → the upstream's JSON-RPC `result`, with `result["_meta"]["warpy/operation_id"]`.
Denied call → JSON-RPC error:

```json
{"code": -32003, "message": "warpy denied: out_of_scope",
 "data": {"operation_id": "op_...", "reason": "out_of_scope", "detail": "resource 'case:C-200' not in grant scope", "op_hash": "sha256:... (only for approval_required)"}}
```

Additive optional error `data` fields ([§9.5](#95-core-models-enums-and-wire-json-fixtures-phases-1-2-3-4)): `rule` (present on `behavior_limit`), `containment` (`ContainmentInfo`, present on a triggering containment denial or `local_containment` block), and `policy_origin` (`PolicyOrigin`, present when step 9 ran and denied).

### Gateway decision pipeline (order matters; first failure wins)

| # | Check | Deny reason |
|---|---|---|
| 1 | Grant JWT signature, `typ`, `aud=warpy-gateway`, expiry | `invalid_token` (also record a sighting) |
| 2 | Replica lease is fresh | `stale_authority` |
| 3 | `chain_problems(grant_id)` is empty (grant + ancestors active and unexpired; runs, deployments, subject/mandate, purpose version active; same tenant) | `grant_inactive` |
| 4 | Active bundle exists for the tenant | `policy_unavailable` |
| 4a | Local behavior guard initialized and ready (`Guard.ready()`) | `guard_unavailable` |
| 4b | Local containment check for `(tenant, run_id)` and any ancestor `run_id` in `chain` on this boundary (marks locally contained ancestor chain unusable) | `behavior_limit` (`rule="local_containment"`) |
| 5 | Tool `{server}/{name}` exists in the bundle | `unknown_tool` |
| 6 | Arguments match the manifest: required present, no unknown names, types right. Canonicalize (RFC 8785), fill `resource` from the template and `recipient` from `recipient_arg` (else `default_recipient`) | `bad_arguments` |
| 7 | `call_problems(scope, ...)` empty for the grant AND every ancestor | `out_of_scope` |
| 8 | Purpose (bundle) lists the tool and the recipient | `purpose_mismatch` |
| 8a | Behavior limits and `active_hours_utc` schedule (`evaluate_candidate`), then learned baseline evaluation (`baseline.deviations`, Phase 4), against the current usage snapshot before Ranger | `behavior_limit` (or `BehaviorFlag`s attached on allow; see [§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3)) |
| 9 | Policy engine, two requests: subject (`user` = principal ID, or mandate ID for mandates; `groups` = principal groups, or `[department]`) and deployment (`user` = deployment ID, `groups = ["deployments"]`). Both: `service="agent-tools"`, `resource={"tenant", "server", "tool"}`, `access="invoke"`, `context={"purpose", "purpose_version", "deployment", "recipient"}`. Carries typed `AccessResult.origin` (`PolicyOrigin`) | `policy_denied` (subject) / `deployment_denied` |
| 10 | `risk == "high"` → `state.approvals[op_hash]` exists and is unexpired. `op_hash = digest({"tenant", "grant_id", "tool", "args"})` | `approval_required` |
| 11 | Serialized final admission + durable commit (under local SQLite lock, zero remote calls): recheck replica freshness/chain/bundle/policy inputs, re-evaluate pure behavior admission against latest durable state, attribute qualifying strikes & local containment/outbox, and seal/write `DecisionRecord` (SQLite WAL, `synchronous=FULL`). Update in-memory head hash/state only after commit | if commit fails: return `evidence_unavailable`, never dispatch; if concurrent final slot exhausted: commit & return `behavior_limit` |

Deny decisions are written too (steps 1–10), so the evidence holds every verdict.
Then on allow: run pre-dispatch rechecks (`check_before_dispatch`: replica freshness,
chain/credential expiry, local containment, `active_hours_utc`, high-risk approval — zero
additional budget or strike charges), mint the operation credential, write `dispatched`,
recheck once more, dispatch upstream, and write outcomes (`confirmed` / `failed` /
`outcome_unknown` after a 30 s upstream timeout).

`request_digest = digest({"tool", "args", "resource", "recipient"})`.

**Observe mode** (`mode="observe"`): run the pipeline with isolated simulated behavior
evaluation, record the verdict with `enforced=false` and `coverage="observable"`, and
return the proposed verdict without dispatch. Observe mode never mutates enforced
counters/blocks, never suspends runs, never posts `POST /v1/anomalies`, and never
contributes to production learning ([§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3)). `warpy observe report` reads these records.

### Operation credential

`OperationClaims` signed by the gateway key (`kid` = boundary ID): `aud = tool.audiences`
(or `[server]`), `jti = operation_id`, `exp = min(now + 60, earliest expires_at in the grant chain)`.

Gateway → tool server: `POST {upstream}/mcp`, JSON-RPC `tools/call` with
`{"name": "<tool without server>", "arguments": <canonical args>}`, headers
`Authorization: Bearer <operation credential>`, `Idempotency-Key: <operation_id>`.

---

## 6. Data boundary — claims data service

The tool server forwards the operation credential unchanged.

`POST /v1/read`, header `Authorization: Bearer <operation credential>`:

```json
{"dataset": "claims", "key": "C-184", "fields": ["case_id", "claimant_name"], "destination": "agent"}
```

`200`:

```json
{"rows": [{"case_id": "C-184", "claimant_name": "Ana Ruiz"}],
 "receipt": {"read_operation_id": "op_...", "parent_operation_id": "op_...", "query_id": "q_...",
             "dataset": "claims", "row_count": 1, "masked_fields": ["claimant_phone"], "decided_at": 1764800000.5}}
```

`403`: `{"error": "denied", "reason": "<code>", "detail": "...", "read_operation_id": "op_..."}` (plus optional additive `rule`, `containment`, `policy_origin`; see [§9.5](#95-core-models-enums-and-wire-json-fixtures-phases-1-2-3-4)).

### Data decision pipeline

| # | Check | Deny reason |
|---|---|---|
| 1 | Operation credential: signature (boundary JWKS), `typ`, `aud` contains `claims-data`, expiry; issuer is a registered gateway | `invalid_credential` |
| 2 | Replica lease fresh | `stale_authority` |
| 3 | `chain_problems(op.grant_id)` empty, using ONLY the grant in this credential | `grant_inactive` |
| 4 | Active bundle for the tenant | `policy_unavailable` |
| 4a | Local behavior guard initialized and ready (`Guard.ready()`) | `guard_unavailable` |
| 4b | Local containment check for `(tenant, op.act.run)` and any ancestor `run_id` on this boundary | `behavior_limit` (`rule="local_containment"`) |
| 5 | The read matches what the tool was approved for: `op.tool` has a `reads` entry for `dataset`; `key == op.args[key_arg]`; `fields ⊆ mapping.fields`; `destination == op.recipient` | `read_mismatch` |
| 6 | Dataset not in the purpose's `denied_datasets` | `dataset_denied` |
| 7 | `"<resource_type>:<key>"` fits the scope of the grant and every ancestor | `out_of_scope` |
| 7a | Behavior limits (`reads_per_operation`) and `active_hours_utc` schedule before Ranger | `behavior_limit` |
| 8 | Policy engine, subject + deployment requests: `service="agent-data"`, `resource={"tenant", "dataset"}`, `access="select"`, same context as the gateway. Carries typed `AccessResult.origin` (`PolicyOrigin`) | `policy_denied` / `deployment_denied` |
| 9 | Serialized final admission + durable `DecisionRecord` write (`boundary="data"`, new read `operation_id`, `parent_operation_id = op.operation_id`, `workflow_id` = root grant ID), atomic read slot / strike / local containment / outbox commit under SQLite lock (zero remote calls) | `evidence_unavailable` (or `behavior_limit` on concurrent slot exhaustion) |

Before running the Trino query, `check_before_read` rechecks replica freshness,
`chain_problems(op.grant_id)`, credential expiry, local containment, and `active_hours_utc`
(zero additional read-slot or strike charges). Restrictions on allow: `{"rows": ["case:C-184"], "columns": fields, "masks": {col: mask}}`
(masks = purpose masks for that dataset, limited to the requested fields). The
data service uses a signed per-read Trino principal `warpy:<tenant>:<purpose>:<nonce>`.
It records the principal, tenant, grant, read op, parent op, canonical read digest,
dataset, approved columns and destination in PostgreSQL. A binding expires by the
earliest grant, operation credential, or authority lease deadline. Ranger's native
Trino policies evaluate that principal and enforce the row and mask restrictions.
Record `confirmed` with the query ID supplied by Trino, linked to both operations.

Masks: `redact` → `'***'`; `partial` → `'***' || substr(col, -4)`; `null` → `NULL`.

**Legacy shared credential route** (to retire at cutover): `GET /legacy/claims/{case_id}`
with header `X-Claims-Api-Key: <shared key>` returns the unmasked row while
`legacy_enabled` is true. Cutover sets it false; `warpy cutover verify` then
expects `401` from every enumerated route that uses the shared key.

---

## 7. Python entry points each owner must provide

| Owner | Must export |
|---|---|
| core (lead) | `warpy.core.ids` (`ANOMALY = "anm"` in Phase 1); `warpy.core.bundle` (`PolicyOrigin`, `AccessResult.origin`, `PolicyBundle.behavior` in Phase 1); `warpy.core.evidence` (`DecisionRecord.policy_origin`, `DecisionRecord.behavior` in Phase 1); `warpy.core.behavior_config` (`BehaviorDefaults`, `PurposeBehavior`, `ToolBehavior`, `MandateBehavior`, `DeviationConfig`, `BaselineP99`, `BaselineEntry`, `BehaviorConfig` in Phase 1); `warpy.core.behavior` (`EffectiveBehavior`, `BehaviorFlag`, `ContainmentInfo`, `BehaviorAnnotation`, `AnomalyReport`, `AnomalyRecord`, `BehaviorCandidate`, `UsageSnapshot`, `BehaviorEvaluation`, `effective_behavior`, `is_within_active_hours`, `evaluate_candidate`, `is_qualifying_denial`, `learned_deny_threshold` in Phase 1); `warpy.core.baseline` (`FEATURE_VERSION = "v1"`, `WorkflowFeatures`, `workflow_features`, `learn`, `deviations` in Phase 4) |
| control | `warpy.control.settings.ControlSettings` (`database_url`, `issuer_key_pem: str \| None`, `operator_tokens: dict[str, {"name", "role"}]`, `heartbeat_seconds=1.0`); `warpy.control.app.create_app(settings) -> FastAPI` (including `POST /v1/anomalies`, `GET /v1/anomalies`, schedule & `children_per_workflow` enforcement in Phase 2) |
| enforce | `warpy.enforce.replica.Replica(control_url, boundary_id, key_pem, lease_seconds=10.0)` with `.start()`, `.stop()`, `.sync_once()`, `.state: AuthorityState`, `.is_fresh() -> bool`, `.checkpoint() -> AuthorityCheckpoint`; `warpy.enforce.evidence_log.EvidenceLog(path)` with `.write(record) -> DecisionRecord`, `.add_outcome(outcome)`, `.start_exporter(control_url, auth)`; `warpy.enforce.gateway.GatewaySettings`, `create_gateway_app(settings) -> FastAPI`; `warpy.enforce.data.ReadDecider`; `warpy.enforce.auth.boundary_assertion(boundary_id, key_pem) -> str`; durable behavior guard + anomaly outbox reporter integrated into `EvidenceLog`, `ToolDecider`, and `ReadDecider` (Phase 2) |
| ranger | `warpy.ranger.compiler.load_governance(path) -> dict`, `compile_bundle(gov, version=None) -> PolicyBundle`, `compile_ranger_policies(bundle) -> dict[str, list[dict]]`, `diff_bundles(old, new) -> list[str]` (including `behavior` parsing, validation, and diffs in Phase 2); `warpy.ranger.admin.RangerAdmin(url, username, password)` with `apply(bundle)`, `drift(bundle) -> list[str]`; `warpy.ranger.pdp.RangerPdpClient(url)` with `authorize(bundle, requests) -> list[AccessResult]` (typed `AccessResult.origin: PolicyOrigin` in Phase 2); `docs/formats/generate.py` updated schemas (Phase 1) |
| sdk | `warpy.sdk.GovernedRun` (`start(...)`, `start_mandate(...)`, `call_tool(tool, args, operation_id=None)`, `delegate(deployment_id, key_pem, scope=None) -> GovernedRun`, `finish()`); `warpy.sdk.ToolDenied` exception (`reason`, `operation_id`, `op_hash`); `warpy.sdk.langgraph` helpers |
| reference | `warpy.reference.claims.{business, mcp_server, data_service}.create_app(...)`, `warpy.reference.claims.seed`, `warpy.stack.start_stack(base_dir, ports=None) -> Stack` (`.urls`, `.tokens`, `.stop()`, keys for seeded deployments) |
| cli | `warpy.cli.main:app` (Typer), including `warpy anomalies` and simulated behavior output in `warpy observe report` (Phase 2), and `warpy behavior learn` (Phase 4) |

---

## 8. Stable reason codes

`invalid_token`, `invalid_credential`, `stale_authority`, `grant_inactive`,
`policy_unavailable`, `unknown_tool`, `bad_arguments`, `out_of_scope`,
`purpose_mismatch`, `policy_denied`, `deployment_denied`, `approval_required`,
`evidence_unavailable`, `read_mismatch`, `dataset_denied`, `upstream_error`,
`behavior_limit`, `guard_unavailable`.
Tests assert on these strings; never rename them.

- `behavior_limit`: a deterministic runtime behavior cap, schedule window (`active_hours_utc`), local containment block (`local_containment`), or opt-in learned threshold (`learned_deny`) rejected the operation ([§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3)).
- `guard_unavailable`: the local boundary behavior guard is uninitialized, still restoring, or failed durable state verification; fails closed with zero agent strikes ([§9.6](#96-boundary-durability-reporter-outbox-and-rollout-order-phases-1-2-3-5)).

---

## 9. Behavior controls

### Phase-to-Contract Index

| Phase | Normative contract sections |
|---|---|
| 0 · Contract and fixtures | [§9.1](#91-scope-and-compatibility-phases-0-1-3-5), [§9.10](#910-normative-phase-0-test-vectors-phases-15) |
| 1 · Shared primitives | [§9.1](#91-scope-and-compatibility-phases-0-1-3-5), [§9.2](#92-policy-schema-defaults-and-override-resolution-phases-1-2), [§9.3](#93-accounting-keys-rolling-windows-and-budget-consumption-phases-1-2), [§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3), [§9.5](#95-core-models-enums-and-wire-json-fixtures-phases-1-2-3-4), [§9.6](#96-boundary-durability-reporter-outbox-and-rollout-order-phases-1-2-3-5), [§9.10](#910-normative-phase-0-test-vectors-phases-15) |
| 2 · Declared limits | [§3b](#3b-root-grant-under-a-mandate-mandate), [§3c](#3c-delegation-child-grant-grant), [§4](#behavior-and-anomalies), [§5](#gateway-decision-pipeline-order-matters-first-failure-wins), [§6](#data-decision-pipeline), [§9.2](#92-policy-schema-defaults-and-override-resolution-phases-1-2), [§9.3](#93-accounting-keys-rolling-windows-and-budget-consumption-phases-1-2), [§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3), [§9.5](#95-core-models-enums-and-wire-json-fixtures-phases-1-2-3-4), [§9.6](#96-boundary-durability-reporter-outbox-and-rollout-order-phases-1-2-3-5), [§9.7](#97-anomaly-reporting-api--control-escalation-phases-2-3), [§9.10](#910-normative-phase-0-test-vectors-phases-15) |
| 3 · Integrated enforcement | [§9.1](#91-scope-and-compatibility-phases-0-1-3-5), [§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3), [§9.5](#95-core-models-enums-and-wire-json-fixtures-phases-1-2-3-4), [§9.6](#96-boundary-durability-reporter-outbox-and-rollout-order-phases-1-2-3-5), [§9.7](#97-anomaly-reporting-api--control-escalation-phases-2-3), [§9.10](#910-normative-phase-0-test-vectors-phases-15) |
| 4 · Learned baselines | [§7](#7-python-entry-points-each-owner-must-provide), [§9.2](#92-policy-schema-defaults-and-override-resolution-phases-1-2), [§9.5](#95-core-models-enums-and-wire-json-fixtures-phases-1-2-3-4), [§9.8](#98-learned-baselines-learner-cli-and-runtime-deviations-phase-4), [§9.10](#910-normative-phase-0-test-vectors-phases-15) |
| 5 · Qualification and release | [§9.1](#91-scope-and-compatibility-phases-0-1-3-5), [§9.6](#96-boundary-durability-reporter-outbox-and-rollout-order-phases-1-2-3-5), [§9.9](#99-qualification-targets-and-acceptance-requirements-phase-5), [§9.10](#910-normative-phase-0-test-vectors-phases-15) |

---

### 9.1 Scope and compatibility (Phases 0, 1, 3, 5)

#### Approved scope change and ownership

- **In scope**:
  - **Deterministic runtime behavior controls**: per-run/per-workflow/per-tool/per-operation/per-mandate rolling-window and lifetime limits, mandate/purpose UTC active-hours schedule enforcement, boundary-local automatic containment on repeated qualifying denials, and control-plane mandate escalation across distinct contained runs.
  - **Offline learned behavioral baselines and runtime deviation flagging**: deterministic feature extraction from verified enforced gateway evidence (`FEATURE_VERSION = "v1"`), nearest-rank p99 baseline promotion through the normal `plan -> apply -> approve` governance flow, runtime deviation flagging (`BehaviorFlag`), and opt-in held-out validated learned denials.
- **Still out of scope**: prompt-injection detection, LLM/prompt content inspection, ML/classifier-based behavioral scoring, exhaustive agent/route discovery, attribution behind indistinguishable shared credentials, and guaranteed cancellation of already-committed external actions.
- **Out-of-scope documentation requests**:
  - **Owner request for `WARPY_PLAN.md`**: `WARPY_PLAN.md` is outside every area's enumerated ownership paths in `AGENTS.md` §3 (`lead` owns `pyproject.toml`, `uv.lock`, `src/warpy/core/**`, `tests/core/**`, `docs/CONTRACTS.md`, `AGENTS.md`, `CLAUDE.md`). The repo owner is requested to approve this replacement under "Out of scope", changing only "behavior scoring": *"Prompt-injection detection, ML or content-based behavior scoring (deterministic behavior limits and offline statistical baseline alerts are in scope, see `docs/CONTRACTS.md` §9), exhaustive discovery, attribution behind indistinguishable shared credentials, and guaranteed cancellation of committed external actions."* Until then, this section governs.
  - **`docs/THREAT_MODEL.md` and `docs/OPERATOR_GUIDE.md`**: owned by `cli` (`AGENTS.md` §3); updated in Phase 3 (Ticket 3K) to document behavior-control threats/mitigations, updated scope, per-instance quota semantics, queued report lag, anomaly tracing, and run/mandate recovery.
  - **`src/warpy/reference/claims/governance.yaml`**: owned by `lead` (Ticket 3L in Phase 3) once compiler support lands.

#### Historical `PolicyBundle` compatibility

- `PolicyBundle` adds `behavior: BehaviorConfig | None = Field(default=None, exclude_if=lambda value: value is None)`. An absent section is **left out of every dump**, never written as `"behavior": null`. Phase 1 raises the floor in `pyproject.toml` to `pydantic>=2.12`, which added `exclude_if`.
- Legacy bundles serialized without `"behavior"` deserialize cleanly with `behavior = None` and dump back byte-for-byte. This matters on the wire: `PolicyBundle` is `extra="forbid"`, so a pre-behavior boundary rejects a snapshot that contains the key at all, even as `null`, and then denies everything as its lease expires.
- `PolicyBundle.content_digest()` needs **no change**. A bundle without the section keeps an identical SHA-256 digest. An explicit section (even an empty `BehaviorConfig()` / `{}`) is dumped and hashed, so adding, changing, or removing it changes the digest.
- At runtime, boundaries and control always evaluate via `effective_behavior(bundle, ...)`, which applies built-in `BehaviorDefaults` and `DeviationConfig` defaults even when `bundle.behavior is None`. Upgraded installations therefore enforce conservative built-in defaults immediately against older active bundles.

#### Historical `DecisionRecord` compatibility

- `DecisionRecord` adds two optional fields:
  - `policy_origin: PolicyOrigin | None`
  - `behavior: BehaviorAnnotation | None`
- Both are declared with the same `Field(default=None, exclude_if=lambda value: value is None)`, so `record_hash` and `_matches_record_hash` need **no change**: a record without them hashes exactly as before, including legacy records sealed before `detail` existed.
- Any modification to `detail`, `policy_origin`, `behavior`, or any other sealed field changes the computed hash and is rejected by `verify_chain`.
- **Later additions**: once records or bundles exist, a new field on any sealed or digested model (including `BehaviorAnnotation`, its nested models, and `BehaviorConfig`'s models) must also be omitted while unset, or old seals and digests stop verifying.

---

### 9.2 Policy schema, defaults, and override resolution (Phases 1, 2)

#### Configuration sections and built-in defaults

`PolicyBundle.behavior` (`BehaviorConfig`) and `governance.yaml` `behavior:` accept six sections (`extra="forbid"` on every model):

| Section | Model | Built-in default / key |
|---|---|---|
| `behavior.defaults` | `BehaviorDefaults` | `calls_per_minute=30`, `denials_per_minute=5`, `calls_per_workflow=500`, `distinct_resources_per_workflow=25`, `reads_per_operation=3`, `children_per_workflow=20`, `escalate_mandate_after=3` |
| `behavior.purposes` | `dict[str, PurposeBehavior]` | `{}` (keyed by purpose name, e.g. `quality-sampling`) |
| `behavior.tools` | `dict[str, ToolBehavior]` | `{}` (keyed by `"server/tool"`, e.g. `claims/send_summary`) |
| `behavior.mandates` | `dict[str, MandateBehavior]` | `{}` (keyed by mandate ID, e.g. `mdt-nightly-quality`) |
| `behavior.deviation` | `DeviationConfig` | `flag_ratio=1.5`, `deny_ratio=3.0`, `min_samples=50`, `deny_floors={}` |
| `behavior.baselines` | `dict[str, BaselineEntry]` | `{}` (keyed by `"<purpose>@<purpose_version>"`, e.g. `claim-review@3`) |

#### Sparse overrides and selector precedence

1. **Defaults**: Start from built-in `BehaviorDefaults`. Any field explicitly provided in `behavior.defaults` replaces that field's built-in default; omitted fields retain built-in defaults.
2. **Purpose override**: If `purpose` has an entry in `behavior.purposes`, every non-`None` field on `PurposeBehavior` **replaces** the shared value from `behavior.defaults` (allowing a purpose to either tighten or relax a shared default) and sets any purpose `calls_per_day` / `active_hours_utc`.
3. **Simultaneously applicable specific caps (`mandates`, `tools`)**:
   - When `mandate_id` has an entry in `behavior.mandates` and/or `tool` has an entry in `behavior.tools`, every non-`None` numeric cap (`calls_per_minute`, `denials_per_minute`, `calls_per_workflow`, `distinct_resources_per_workflow`, `reads_per_operation`, `children_per_workflow`, `escalate_mandate_after`, `calls_per_day`, `tool_calls_per_hour`) combines via **`min`** over the resolved base/purpose cap and all applicable specific overrides (`mandate`, `tool`). A specific override cannot loosen a resolved base/purpose cap; when both a purpose and a mandate (or a purpose and a tool, e.g. `reads_per_operation`) set a cap, the **smallest** (`min`) cap wins.
4. **Schedule intersection (`active_hours_utc`)**:
   - Collect all non-`None` `active_hours_utc` tuples from applicable selectors (`purpose`, `mandate`).
   - If none are configured, no UTC schedule restriction applies (`active_hours_windows = []`).
   - If one or more are configured, `now` (in UTC) must fall inside the **intersection** of every applicable `[start, end)` UTC window. If multiple windows have an empty intersection, all timestamps are denied outside active hours.
5. **Limit source**: The resolved source is `builtin` for a shared value equal to its built-in default and `defaults` for a changed shared value. Selector sources are `purpose:<name>`, `mandate:<id>`, and `tool:<server/tool>`. A purpose replaces the shared source for each explicit cap. If a specific cap ties the current cap, keep the current source. Apply the mandate selector before the tool selector. An intersected schedule joins the applicable selector sources with ` & `, in purpose then mandate order.
6. **Learned denial tightening**:
   - When learned denial is enabled for an eligible feature (`deny_floors[feature] > 0`, `p99 > 0`, `sample_count >= min_samples`, and matching `declared_cap is not None`), the effective learned deny threshold is:
     `min(declared_cap, max(reviewed_floor, deny_ratio * p99))`
     (evaluated against `observed > threshold` in Phase 4, [§9.8](#98-learned-baselines-learner-cli-and-runtime-deviations-phase-4)). A learned threshold can only tighten an existing declared cap; it never relaxes a declared cap.

#### Validation rules and `GovernanceError`

- **Positive strict integers**: Every count/cap field (`BehaviorDefaults.*`, non-`None` numeric fields on `PurposeBehavior`, `ToolBehavior`, `MandateBehavior`, `DeviationConfig.min_samples`, `DeviationConfig.deny_floors` values, `BaselineEntry.sample_count`, `BaselineEntry.tool_samples` values) MUST be `StrictInt` (`> 0`). Booleans (`True`/`False`), floats, strings, zero, and negative values are rejected.
- **`DeviationConfig` ratios**: `flag_ratio` and `deny_ratio` reject booleans, must be finite (`math.isfinite`), and must satisfy `deny_ratio > flag_ratio >= 1.0`. `deny_floors` keys must belong to `{"calls_per_minute", "calls_per_workflow", "distinct_resources_per_workflow", "denials_per_minute", "tool_calls_per_hour"}`.
- **`active_hours_utc`**: Must be a 2-element sequence `(start, end)` of `StrictInt` where `0 <= start <= 23`, `0 <= end <= 23`, and **`start != end`** (equal endpoints such as `[2, 2]` are rejected). Semantics are UTC half-open `[start:00:00, end:00:00)`:
  - `start < end` (e.g. `[2, 4]`): permits `02:00:00` through `03:59:59.999...` UTC (`start <= utc_hour < end`).
  - `start > end` (midnight wrap, e.g. `[22, 2]`): permits `22:00:00` through `01:59:59.999...` UTC (`utc_hour >= start or utc_hour < end`).
- **`BaselineP99` / `BaselineEntry`**: All numeric p99 fields reject booleans, must be finite, and must be `>= 0.0`. `window_start` and `window_end` must be finite with `window_end >= window_start`. `feature_version` must be non-empty (`"v1"`).
- **Cross-references in `governance.yaml`**:
  - Every key in `behavior.purposes` must exist in `purposes`.
  - Every key in `behavior.tools` must exist in `connectors` as `"server/tool"`.
  - Every key in `behavior.mandates` must exist in `mandates`.
  - Every key in `behavior.baselines` must match `"<purpose>@<version>"` where `<purpose>` exists in `purposes` and `<version>` is a positive integer.
- **Deterministic errors**: `parse_governance` / `load_governance` collect schema and cross-reference failures into deterministic `GovernanceError` messages prefixed by dotted field path (e.g. `behavior.tools.claims/nope: unknown tool 'claims/nope'`, `behavior.purposes.missing: unknown purpose 'missing'`, `behavior.mandates.mdt-missing: unknown mandate 'mdt-missing'`, `behavior.mandates.mdt-nightly-quality.active_hours_utc: start and end hours must differ`).

#### Shared candidate YAML fixture (compiler / CLI fixture)

```yaml
behavior:
  defaults:
    calls_per_minute: 30
    denials_per_minute: 5
    calls_per_workflow: 500
    distinct_resources_per_workflow: 25
    reads_per_operation: 3
    children_per_workflow: 20
    escalate_mandate_after: 3
  purposes:
    quality-sampling: {distinct_resources_per_workflow: 3}
  tools:
    claims/send_summary: {tool_calls_per_hour: 5}
  mandates:
    mdt-nightly-quality: {calls_per_day: 100, active_hours_utc: [2, 4]}
  deviation: {flag_ratio: 1.5, deny_ratio: 3.0, min_samples: 50}
  baselines: {}
```

---

### 9.3 Accounting keys, rolling windows, and budget consumption (Phases 1, 2)

| Rule | Default | Accounting key | Window definition | Incrementing event |
|---|---|---|---|---|
| `calls_per_minute` | `30` | `(tenant, run_id, boundary_id)` (gateway) | Rolling 60 s `(now - 60.0, now]` | Each durably admitted enforced gateway tool call |
| `calls_per_workflow` | `500` | `(tenant, root_grant_id, boundary_id)` (gateway) | Workflow lifetime (root grant usable lifetime) | Each durably admitted enforced gateway tool call across root and all descendant runs |
| `distinct_resources_per_workflow` | `25` | `(tenant, root_grant_id, boundary_id)` (gateway) | Workflow lifetime | First durably admitted enforced gateway call with each distinct non-null canonical `resource` |
| `tool_calls_per_hour` | none (optional per tool) | `(tenant, run_id, boundary_id, full_tool_name)` (gateway) | Rolling 3600 s `(now - 3600.0, now]` | Each durably admitted enforced gateway call to `full_tool_name` |
| `reads_per_operation` | `3` | `(tenant, issuing_gateway_id, parent_operation_id, boundary_id)` (data) | Parent operation credential lifetime (`op.exp`) | Each durably admitted enforced data read under that operation credential |
| `denials_per_minute` | `5` | `(tenant, run_id, boundary_id)` (gateway, data, or `"control"`) | Rolling 60 s `(now - 60.0, now]` | Each final, authenticated, qualifying enforced denial ([§9.4](#94-decision-pipelines-reason-precedence-policy-origins-and-strike-attribution-phases-1-2-3)); the N-th triggers containment |
| `children_per_workflow` | `20` | `(tenant, root_grant_id)` (control) | Workflow lifetime | Every successfully issued child grant (`depth >= 1`), including expired or revoked children |
| `calls_per_day` | none (optional per mandate/purpose) | `(tenant, mandate_id, boundary_id)` (gateway) | UTC calendar day `YYYY-MM-DD` (resets `00:00:00 UTC`) | Each durably admitted enforced gateway tool call across all runs of `mandate_id` |
| `active_hours_utc` | none (optional per mandate/purpose) | `(tenant, purpose, mandate_id)` (control exchange, gateway, data) | UTC time-of-day half-open `[start, end)` | Read-only check at `now`; outside window denies without consuming budget or adding strikes |
| `escalate_mandate_after` | `3` | `(tenant, mandate_id)` (control) | Rolling 24 h `(committed_at - 86400.0, committed_at]` | Distinct contained `run_id`s of `mandate_id`, counted once per `run_id` by control durable containment `committed_at` |

#### Consumption and zero-charge invariants

- **Boundary condition**: Usage budgets permit equality (`current_count < cap` before commit, so `count_after <= cap` succeeds; `current_count >= cap` denies with `behavior_limit` on the first excess attempt).
- **Non-null canonical resource rule**: `distinct_resources_per_workflow` inspects only non-null canonical `resource` values derived from `ToolManifest.resource`. A tool with `resource is None` consumes 0 distinct-resource slots. A repeated call or read targeting a `resource` already recorded for `(tenant, root_grant_id, boundary_id)` consumes **0** new slots and is **allowed** even when `distinct_count == cap`.
- **Cross-boundary pairing**: One admitted gateway call followed by two admitted data reads under its operation credential consumes **1** gateway `calls_per_minute` / `calls_per_workflow` slot on the gateway and **2** `reads_per_operation` slots on the data boundary.
- **Reservation persistence**: Once a gateway or data admission commits its `DecisionRecord` (`verdict="allow"`), its consumed slots persist permanently even if the downstream dispatch/read subsequently returns `failed`, `outcome_unknown`, or is rejected by `check_before_dispatch` / `check_before_read`.
- **Zero-charge operations**: `check_before_dispatch`, `check_before_read` (including streaming/query callbacks), evidence replay/export (`POST /v1/evidence/records`, `GET /v1/evidence/verify`, `GET /v1/evidence/export`), `POST /v1/anomalies` retries, and observe-mode evaluations (`mode="observe"`) add **0** enforced usage slots and **0** enforced strikes.
- **Caller-supplied `operation_id` rule**: Passing `_meta["warpy/operation_id"]` enables upstream idempotency and trace correlation, but **never** makes a new `ToolDecider.decide` or `ReadDecider.decide` admission free: every admitted evaluation consumes a budget slot, and every denied retry is evaluated and tracked as a new denial attempt.

---

### 9.4 Decision pipelines, reason precedence, policy origins, and strike attribution (Phases 1, 2, 3)

#### Pipeline ordering

1. **Gateway (`ToolDecider.decide`)**: Steps `1 -> 2 -> 3 -> 4 -> 4a (guard_unavailable) -> 4b (local_containment) -> 5 -> 6 -> 7 -> 8 -> 8a (behavior limits, active_hours_utc, baseline deviations) -> 9 (Ranger PDP with PolicyOrigin) -> 10 -> 11 (serialized final admission + strike/containment + durable DecisionRecord write)`.
   - `check_before_dispatch` runs before signing/dispatching and again before posting upstream: rechecks replica freshness, `chain_expires_at > now`, local containment (`behavior_limit`, `rule="local_containment"`), `active_hours_utc` (`behavior_limit`, `rule="active_hours_utc"`), and high-risk approval (`approval_required`).
2. **Data boundary (`ReadDecider.decide`)**: Steps `1 -> 2 -> 3 -> 4 -> 4a (guard_unavailable) -> 4b (local_containment) -> 5 -> 6 -> 7 -> 7a (reads_per_operation, active_hours_utc) -> 8 (Ranger PDP with PolicyOrigin) -> 9 (serialized final admission + strike/containment + durable DecisionRecord write)`.
   - `check_before_read` runs before querying and via the reader callback: rechecks replica freshness, `chain_problems(op.grant_id)`, `op.exp > now`, local containment (`behavior_limit`, `rule="local_containment"`), and `active_hours_utc` (`behavior_limit`, `rule="active_hours_utc"`).
3. **Control (`POST /oauth/token`)**:
   - `3b` (mandate): verifies actor, mandate, active bundle, sponsor, review date, purpose, and `active_hours_utc`. Out-of-window returns OAuth `400 invalid_grant`, creates **0** runs/grants, and adds **0** strikes.
   - `3c` (delegation): validates parent & child context, queries Ranger PDP (`delegate`, typed `PolicyOrigin`), then in `Store.write()` rechecks context, `max_depth`, `max_children`, `max_active_descendants`, cumulative `children_per_workflow`, and scope narrowing.
   - `3a` and `3c` do not check `active_hours_utc`. A purpose schedule is enforced when those grants are used, at every tool and data admission.

#### Rule order when several limits fail

The first failing rule sets `behavior.rule`, `observed` and `limit`; one attempt adds at most one strike.

- Gateway step `8a`: `active_hours_utc`, `calls_per_minute`, `calls_per_workflow`, `distinct_resources_per_workflow`, `tool_calls_per_hour`, `calls_per_day`, then `learned_deny`. The schedule is first so that a closed window never counts as probing.
- Data step `7a`: `active_hours_utc`, then `reads_per_operation`.

#### Already-locally-contained behavior and ancestor invalidation

- Step `4b` executes immediately after `policy_unavailable` (step `4`) and guard readiness (`4a`).
- If `(tenant, run_id)` has a local containment block on that boundary while the replica's grant chain still appears active:
  - Step `4b` rejects immediately with `reason="behavior_limit"`, `behavior.rule="local_containment"`, and the existing `ContainmentInfo`.
  - Adds **0** strikes and emits **0** duplicate `AnomalyReport`s.
- **Locally contained ancestor**: On a boundary where an ancestor grant's `run_id` in `grant_chain` is locally contained, step `4b` marks that ancestor chain unusable on that same boundary and rejects the descendant's call with `reason="behavior_limit"`, `behavior.rule="local_containment"`, adding **0** strikes and emitting **0** duplicate reports.
- Once control's suspension (`run.updated` with `status="suspended"`) replicates to the boundary, step `3` (`chain_problems`) precedes step `4b` and returns `grant_inactive`.

#### Typed `PolicyOrigin` for Ranger PDP decisions

`RangerPdpClient.authorize` returns `AccessResult` with typed `origin: PolicyOrigin`:

| `PolicyOrigin` | Meaning | Qualifying strike? |
|---|---|---|
| `"allowed"` | Ranger returned `ALLOW`, matching `requestId`, valid `policy.id` and `policy.version == bundle.ranger_policy_versions[policy_id]` | No (allow) |
| `"policy_denied"` | Well-formed Ranger PDP refusal on the subject (or delegation) request | **Yes (1 strike)** |
| `"deployment_denied"` | Well-formed Ranger PDP refusal on the deployment request (subject allowed) | **Yes (1 strike)** |
| `"pdp_timeout"` | HTTP timeout (`httpx.TimeoutException`) calling Ranger PDP | **No (0 strikes)** |
| `"pdp_unreachable"` | Connection error, non-2xx HTTP status, or unconfigured PDP client | **No (0 strikes)** |
| `"pdp_invalid_reply"` | Non-JSON body, schema validation error, `requestId` mismatch, missing permission/policy metadata, or response count mismatch | **No (0 strikes)** |
| `"pdp_stale_revision"` | `policy.version != bundle.ranger_policy_versions.get(str(policy.id))` | **No (0 strikes)** |
| `"missing_identity"` | Principal or mandate absent from `AuthorityState` (or missing required request tenant/context) before/during PDP request | **No (0 strikes)** |

The PDP client answers one request at a time and cannot tell a subject request from a deployment request, so it returns `"policy_denied"` for any genuine refusal. The caller (`ask_policy`) relabels it `"deployment_denied"` when the refused request is the deployment one.

Public deny reason codes stay `policy_denied` (or `deployment_denied`), while `DecisionRecord.policy_origin` (and additive error `data["policy_origin"]`) distinguishes genuine policy refusals from infrastructure/stale failures.

#### Qualifying vs. non-qualifying denial table

| Outcome / Deny reason | Condition | Qualifying strike? | Notes |
|---|---|---|---|
| `unknown_tool`, `bad_arguments`, `out_of_scope`, `purpose_mismatch`, `read_mismatch`, `dataset_denied` | Enforced decision | **Yes (1 strike)** | Authentic run/argument/scope error |
| `policy_denied`, `deployment_denied` | `policy_origin in {"policy_denied", "deployment_denied"}` | **Yes (1 strike)** | Genuine standing-policy refusal |
| `policy_denied`, `deployment_denied` | `policy_origin in {"pdp_timeout", "pdp_unreachable", "pdp_invalid_reply", "pdp_stale_revision", "missing_identity"}` | **No (0 strikes)** | Outage, stale revision, or missing identity fails closed without punishing agent |
| `behavior_limit` | Budget cap (`calls_per_minute`, `calls_per_workflow`, `distinct_resources_per_workflow`, `tool_calls_per_hour`, `reads_per_operation`, `calls_per_day`) or `learned_deny` | **Yes (1 strike)** | Exhausted budget or learned deny |
| `behavior_limit` | `rule == "active_hours_utc"` | **No (0 strikes)** | Expected schedule closure |
| `behavior_limit` | `rule == "local_containment"` | **No (0 strikes)** | Already contained; no extra strikes or duplicate reports |
| `approval_required` | 1st denial for `(tenant, run_id, op_hash)` in `(now - 60.0, now]` | **No (0 strikes)** | Exempts initial pending approval prompt |
| `approval_required` | 2nd+ denial for same `(tenant, run_id, op_hash)` in `(now - 60.0, now]` | **Yes (1 strike)** | Repeated unapproved polling of high-risk op |
| Child exchange denial (`POST /oauth/token` `3c`) | Authenticated parent; `cross-tenant`, `invalid_scope`, depth / `max_children` / `max_active_descendants` / `children_per_workflow`, or explicit Ranger delegation refusal (`policy_denied` / `deployment_denied`) | **Yes (1 strike on parent `run_id`)** | Persisted in `Store.write()` with internal control anomaly; never rolled back on HTTP 400 |
| `invalid_token`, `invalid_credential`, `stale_authority`, `grant_inactive`, `policy_unavailable`, `guard_unavailable`, `evidence_unavailable`, `upstream_error` | Any | **No (0 strikes)** | Unauthenticated, infrastructure, or pre-guard authority state |
| Any denial in `mode="observe"` | `enforced == False` | **No (0 strikes)** | Simulated only; never mutates enforced counters or blocks |

#### Containment preservation, observe mode, and control exchange commit rules

- **Preserving primary reason on containment**: When the N-th qualifying denial triggers local containment (`denial_count >= denials_per_minute` on a run not yet contained; `>=` so that a lowered limit still contains), the decision keeps its **primary `reason`** (e.g. `out_of_scope`, `unknown_tool`, `policy_denied`, `behavior_limit`), and attaches `containment` (`ContainmentInfo`) to both `DecisionRecord.behavior.containment` and error `data["containment"]`. `ContainmentInfo.triggered_rule` is `behavior.rule` when that denial was `behavior_limit`, otherwise its `reason`. `is_qualifying_denial`'s `same_op_approval_denials_in_minute` counts **earlier** `approval_required` denials of that operation, so `0` is exempt.
- **Observe mode (`mode="observe"`)**: Runs an isolated simulated behavior evaluation over observe-only state and records `enforced=False`, `coverage="observable"` with `DecisionRecord.behavior` populated (`simulated_deny=True` if behavior limits would have denied, plus any simulated `flags`). Observe mode **never** suspends runs, **never** mutates enforced counters or `local_blocks`, **never** posts `POST /v1/anomalies`, and **never** feeds Phase 4 production baselines.
- **Control exchange commit semantics**: On qualifying parent-run exchange denials in `POST /oauth/token` (`3c`), `Store.write()` commits the strike counter, internal exchange anomaly (`boundary_id="control"`), and any resulting parent run suspension / mandate escalation *before* returning HTTP `400` (`invalid_grant`, `invalid_scope`, or `unauthorized_client`). Control MUST NOT raise `ExchangeError` inside the `Store.write()` context manager in a way that triggers a SQLAlchemy rollback; instead, commit first and then return the OAuth `400` response. Mandate exchanges outside `active_hours_utc` create 0 runs/grants and add 0 strikes.
- **Replayed exchanges add nothing**: the strike transaction also consumes the actor assertion's `jti`. A Ranger refusal is decided before the issuing transaction, so without this a captured request could be replayed to contain the parent run. A reused `jti` is rejected with 0 strikes.

---

### 9.5 Core models, enums, and wire JSON fixtures (Phases 1, 2, 3, 4)

#### Modules, IDs, and model definitions

- **`warpy.core.ids`**: Add `ANOMALY = "anm"` (`new_id(ids.ANOMALY) -> "anm_<hex>"`).
- **`warpy.core.bundle`**:
  - `PolicyOrigin = Literal["allowed", "policy_denied", "deployment_denied", "pdp_timeout", "pdp_unreachable", "pdp_invalid_reply", "pdp_stale_revision", "missing_identity"]`
  - `AccessResult`: add `origin: PolicyOrigin | None = None`.
  - `PolicyBundle`: add `behavior: BehaviorConfig | None`, omitted from dumps while unset ([§9.1](#91-scope-and-compatibility-phases-0-1-3-5)).
- **`warpy.core.evidence`**:
  - `DecisionRecord`: add `policy_origin: PolicyOrigin | None`, `behavior: BehaviorAnnotation | None`, both omitted from dumps while unset ([§9.1](#91-scope-and-compatibility-phases-0-1-3-5)).
- **Import direction** (no cycles): `behavior_config` ← `bundle` ← `behavior` ← `evidence` ← `baseline`. `PolicyBundle` needs the config models, while the evaluator needs `PolicyBundle` and `PolicyOrigin`, so they cannot share one module.
- **`warpy.core.behavior_config`** (Phase 1, the governed settings; imports nothing from `bundle`, `behavior`, `evidence` or `baseline`):
  - `BehaviorDefaults` (`extra="forbid"`): `calls_per_minute: StrictInt = 30`, `denials_per_minute: StrictInt = 5`, `calls_per_workflow: StrictInt = 500`, `distinct_resources_per_workflow: StrictInt = 25`, `reads_per_operation: StrictInt = 3`, `children_per_workflow: StrictInt = 20`, `escalate_mandate_after: StrictInt = 3` (all `> 0`).
  - `PurposeBehavior` (`extra="forbid"`): `calls_per_minute: StrictInt | None = None`, `denials_per_minute: StrictInt | None = None`, `calls_per_workflow: StrictInt | None = None`, `distinct_resources_per_workflow: StrictInt | None = None`, `reads_per_operation: StrictInt | None = None`, `children_per_workflow: StrictInt | None = None`, `escalate_mandate_after: StrictInt | None = None`, `calls_per_day: StrictInt | None = None`, `active_hours_utc: tuple[StrictInt, StrictInt] | None = None`.
  - `ToolBehavior` (`extra="forbid"`): `tool_calls_per_hour: StrictInt | None = None`, `reads_per_operation: StrictInt | None = None`.
  - `MandateBehavior` (`extra="forbid"`): `calls_per_minute: StrictInt | None = None`, `denials_per_minute: StrictInt | None = None`, `calls_per_workflow: StrictInt | None = None`, `distinct_resources_per_workflow: StrictInt | None = None`, `reads_per_operation: StrictInt | None = None`, `children_per_workflow: StrictInt | None = None`, `escalate_mandate_after: StrictInt | None = None`, `calls_per_day: StrictInt | None = None`, `active_hours_utc: tuple[StrictInt, StrictInt] | None = None`.
  - `DeviationConfig` (`extra="forbid"`): `flag_ratio: float = 1.5`, `deny_ratio: float = 3.0`, `min_samples: StrictInt = 50`, `deny_floors: dict[str, StrictInt] = {}`.
  - `BaselineP99` (`extra="forbid"`): `calls_per_minute: float | None = None`, `calls_per_workflow: float | None = None`, `distinct_resources_per_workflow: float | None = None`, `denials_per_minute: float | None = None`, `tool_calls_per_hour: dict[str, float] = {}`.
  - `BaselineEntry` (`extra="forbid"`): `feature_version: str = "v1"`, `sample_count: StrictInt`, `window_start: float`, `window_end: float`, `p99: BaselineP99`, `seen_tools: list[str] = []`, `tool_samples: dict[str, StrictInt] = {}`.
  - `BehaviorConfig` (`extra="forbid"`): `defaults: BehaviorDefaults = BehaviorDefaults()`, `purposes: dict[str, PurposeBehavior] = {}`, `tools: dict[str, ToolBehavior] = {}`, `mandates: dict[str, MandateBehavior] = {}`, `deviation: DeviationConfig = DeviationConfig()`, `baselines: dict[str, BaselineEntry] = {}`.
- **`warpy.core.behavior`** (Phase 1, pure — zero I/O, imports no HTTP/DB/clock state and never imports `baseline` or `evidence`):
  - `EffectiveBehavior`: `calls_per_minute: int`, `denials_per_minute: int`, `calls_per_workflow: int`, `distinct_resources_per_workflow: int`, `reads_per_operation: int`, `children_per_workflow: int`, `escalate_mandate_after: int`, `tool_calls_per_hour: int | None = None`, `calls_per_day: int | None = None`, `active_hours_windows: list[tuple[int, int]] = []`, `deviation: DeviationConfig = DeviationConfig()`, `baseline: BaselineEntry | None = None`, `sources: dict[str, str] = {}`.
  - `BehaviorFlag`: `feature: str`, `kind: Literal["ratio_exceeded", "unseen_tool"]`, `observed: float | str`, `baseline: float | None = None`, `threshold: float | None = None`, `ratio: float | None = None`, `tool: str | None = None`, `baseline_version: str | None = None`, `detail: str = ""`.
  - `ContainmentInfo`: `anomaly_id: str`, `run_id: str`, `action: Literal["local_contain"] = "local_contain"`, `triggered_rule: str`, `denial_count: int`, `denial_limit: int`, `contained_at: float`.
  - `BehaviorAnnotation`: `rule: str | None = None`, `observed: int | float | None = None`, `limit: int | float | None = None`, `limit_source: str | None = None`, `window_seconds: int | None = None`, `strike_added: bool = False`, `denial_count: int | None = None`, `denial_limit: int | None = None`, `containment: ContainmentInfo | None = None`, `flags: list[BehaviorFlag] = []`, `baseline_key: str | None = None`, `simulated_deny: bool = False`.
  - `AnomalyReport` (`extra="forbid"`): `anomaly_id: str`, `decision_id: str`, `boundary_id: str`, `detected_at: float`, `tenant: str`, `run_id: str`, `grant_id: str`, `workflow_id: str`, `policy_version: str | None = None`, `rule: str`, `action: Literal["flag", "contain"]`, `observed: float`, `threshold: float`, `detail: str = ""` (`len(detail) <= 512`).
  - `AnomalyRecord`: `anomaly_id: str`, `decision_id: str`, `boundary_id: str`, `detected_at: float`, `committed_at: float`, `tenant: str`, `run_id: str`, `grant_id: str`, `workflow_id: str`, `mandate_id: str | None = None`, `policy_version: str | None = None`, `rule: str`, `action: Literal["flag", "contain"]`, `observed: float`, `threshold: float`, `detail: str = ""`, `action_taken: Literal["flagged", "run_suspended", "mandate_suspended", "none"]`, `revocation_id: str | None = None`.
  - Pure evaluator types and functions (no I/O):
    - `BehaviorCandidate`: `boundary: Literal["gateway", "data", "control"]`, `tenant: str`, `purpose: str`, `purpose_version: int`, `mandate_id: str | None = None`, `tool: str | None = None`, `resource: str | None = None`, `locally_contained: bool = False`, `is_child_exchange: bool = False`, `baseline_entry: BaselineEntry | None = None`.
    - `UsageSnapshot`: `calls_in_minute: int = 0`, `calls_in_workflow: int = 0`, `distinct_resources_in_workflow: int = 0`, `resource_seen: bool = False`, `tool_calls_in_hour: int = 0`, `reads_in_operation: int = 0`, `children_in_workflow: int = 0`, `mandate_calls_today: int = 0`, `denials_in_minute: int = 0`, `same_op_approval_denials_in_minute: int = 0`.
    - `BehaviorEvaluation`: `allowed: bool`, `reason: str | None = None`, `rule: str | None = None`, `observed: int | float | None = None`, `limit: int | float | None = None`, `limit_source: str | None = None`, `window_seconds: int | None = None`, `detail: str = ""`, `flags: list[BehaviorFlag] = []`, `baseline_key: str | None = None`.
    - `effective_behavior(bundle: PolicyBundle | None, *, purpose: str | None = None, tool: str | None = None, mandate_id: str | None = None, purpose_version: int | None = None) -> EffectiveBehavior`
    - `is_within_active_hours(windows: list[tuple[int, int]], now: float) -> bool`
    - `evaluate_candidate(candidate: BehaviorCandidate, usage_snapshot: UsageSnapshot, now: float, *, effective: EffectiveBehavior | None = None, bundle: PolicyBundle | None = None) -> BehaviorEvaluation`
    - `is_qualifying_denial(reason: str, *, policy_origin: PolicyOrigin | None = None, rule: str | None = None, same_op_approval_denials_in_minute: int = 0) -> bool`
    - `learned_deny_threshold(feature: str, p99: float, declared_cap: int | None, deviation: DeviationConfig) -> int | None`
- **`warpy.core.baseline`** (Phase 4, pure — zero I/O):
  - `FEATURE_VERSION = "v1"`
  - `WorkflowFeatures`: `tenant: str`, `purpose: str`, `purpose_version: int`, `workflow_id: str`, `calls_per_minute: int`, `calls_per_workflow: int`, `distinct_resources_per_workflow: int`, `denials_per_minute: int`, `tool_calls_per_hour: dict[str, int]`, `seen_tools: list[str]`, `window_start: float`, `window_end: float`.
  - `workflow_features(records: Sequence[DecisionRecord]) -> list[WorkflowFeatures]`
  - `learn(records: Sequence[DecisionRecord], *, min_samples: int = 50, since: float | None = None, until: float | None = None, trailing_window_seconds: float = 3600.0, completed_workflows: set[str] | None = None) -> dict[str, BaselineEntry]`
  - `deviations(candidate: BehaviorCandidate, usage_snapshot: UsageSnapshot, effective: EffectiveBehavior) -> tuple[list[BehaviorFlag], BehaviorEvaluation | None]`
- **Who calls what**: `evaluate_candidate` checks declared limits and the schedule only. From Phase 4 the boundary calls `deviations` after `evaluate_candidate` allows, attaches the flags to its record, and applies the returned `BehaviorEvaluation` if it is a learned denial. A declared-limit denial carries no flags.

#### Additive error response fields (gateway & data boundary)

- Gateway JSON-RPC `-32003` `error.data` adds optional fields alongside `operation_id`, `reason`, `detail`, `op_hash`:
  - `rule: str` (when `reason == "behavior_limit"`)
  - `containment: ContainmentInfo` (when the call triggered local containment or hit `rule == "local_containment"`)
  - `policy_origin: PolicyOrigin` (when step 9 denied)
- Data boundary `403` JSON adds the same optional `rule`, `containment`, and `policy_origin` fields alongside `error`, `reason`, `detail`, `read_operation_id`.

#### Wire JSON fixtures

**1. `PolicyBundle.behavior` (`BehaviorConfig`)**:

```json
{
  "defaults": {
    "calls_per_minute": 30,
    "denials_per_minute": 5,
    "calls_per_workflow": 500,
    "distinct_resources_per_workflow": 25,
    "reads_per_operation": 3,
    "children_per_workflow": 20,
    "escalate_mandate_after": 3
  },
  "purposes": {
    "quality-sampling": {
      "calls_per_minute": null,
      "denials_per_minute": null,
      "calls_per_workflow": null,
      "distinct_resources_per_workflow": 3,
      "reads_per_operation": null,
      "children_per_workflow": null,
      "escalate_mandate_after": null,
      "calls_per_day": null,
      "active_hours_utc": null
    }
  },
  "tools": {
    "claims/send_summary": {
      "tool_calls_per_hour": 5,
      "reads_per_operation": null
    }
  },
  "mandates": {
    "mdt-nightly-quality": {
      "calls_per_minute": null,
      "denials_per_minute": null,
      "calls_per_workflow": null,
      "distinct_resources_per_workflow": null,
      "reads_per_operation": null,
      "children_per_workflow": null,
      "escalate_mandate_after": null,
      "calls_per_day": 100,
      "active_hours_utc": [2, 4]
    }
  },
  "deviation": {
    "flag_ratio": 1.5,
    "deny_ratio": 3.0,
    "min_samples": 50,
    "deny_floors": {}
  },
  "baselines": {}
}
```

**2. `DecisionRecord` (with `policy_origin` and `behavior` containment + flags)**:

```json
{
  "record_id": "rec_0193a1b2c3d4e5f6a7b8c0",
  "tenant": "acme",
  "boundary": "gateway",
  "boundary_id": "gateway-1",
  "operation_id": "op_0193a1b2c3d4e5f6a7b8c4",
  "parent_operation_id": null,
  "workflow_id": "grt_0193a1b2c3d4e5f6a7b8c2",
  "verdict": "deny",
  "enforced": true,
  "reason": "policy_denied",
  "detail": "Ranger denied the requested permission",
  "restrictions": {"resource": "case:C-184", "recipient": "agent"},
  "grant_id": "grt_0193a1b2c3d4e5f6a7b8c2",
  "grant_chain": ["grt_0193a1b2c3d4e5f6a7b8c2"],
  "subject": "mandate:mdt-nightly-quality",
  "deployment_id": "dep-claims-assistant",
  "run_id": "run_0193a1b2c3d4e5f6a7b8c1",
  "mandate_id": "mdt-nightly-quality",
  "purpose": "quality-sampling",
  "purpose_version": 1,
  "action": "claims/get_claim",
  "resource": "case:C-184",
  "recipient": "agent",
  "request_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  "policy_version": "20261207.120000-abcdef12",
  "policy_ids": [],
  "authority": {"seq": 42, "lease_until": 1764800010.0, "fresh": true},
  "coverage": "enforced",
  "decided_at": 1764800000.412,
  "latency_ms": 2.415,
  "policy_origin": "policy_denied",
  "behavior": {
    "rule": null,
    "observed": null,
    "limit": null,
    "limit_source": null,
    "window_seconds": null,
    "strike_added": true,
    "denial_count": 5,
    "denial_limit": 5,
    "containment": {
      "anomaly_id": "anm_0193a1b2c3d4e5f6a7b8c9",
      "run_id": "run_0193a1b2c3d4e5f6a7b8c1",
      "action": "local_contain",
      "triggered_rule": "policy_denied",
      "denial_count": 5,
      "denial_limit": 5,
      "contained_at": 1764800000.412
    },
    "flags": [
      {
        "feature": "calls_per_minute",
        "kind": "ratio_exceeded",
        "observed": 7.0,
        "baseline": 4.0,
        "threshold": 6.0,
        "ratio": 1.75,
        "tool": null,
        "baseline_version": "v1",
        "detail": "calls_per_minute 7 exceeds flag threshold 6.0 (1.5x p99 4.0)"
      }
    ],
    "baseline_key": "quality-sampling@1",
    "simulated_deny": false
  },
  "prev_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
}
```

**3. `AnomalyReport` (sent to `POST /v1/anomalies`)**:

```json
{
  "anomaly_id": "anm_0193a1b2c3d4e5f6a7b8c9",
  "decision_id": "rec_0193a1b2c3d4e5f6a7b8c0",
  "boundary_id": "gateway-1",
  "detected_at": 1764800000.412,
  "tenant": "acme",
  "run_id": "run_0193a1b2c3d4e5f6a7b8c1",
  "grant_id": "grt_0193a1b2c3d4e5f6a7b8c2",
  "workflow_id": "grt_0193a1b2c3d4e5f6a7b8c2",
  "policy_version": "20261207.120000-abcdef12",
  "rule": "denials_per_minute",
  "action": "contain",
  "observed": 5.0,
  "threshold": 5.0,
  "detail": "5 qualifying denials in 60s (last: policy_denied)"
}
```

**4. `AnomalyRecord` (stored by control and returned by `GET /v1/anomalies`)**:

```json
{
  "anomaly_id": "anm_0193a1b2c3d4e5f6a7b8c9",
  "decision_id": "rec_0193a1b2c3d4e5f6a7b8c0",
  "boundary_id": "gateway-1",
  "detected_at": 1764800000.412,
  "committed_at": 1764800000.455,
  "tenant": "acme",
  "run_id": "run_0193a1b2c3d4e5f6a7b8c1",
  "grant_id": "grt_0193a1b2c3d4e5f6a7b8c2",
  "workflow_id": "grt_0193a1b2c3d4e5f6a7b8c2",
  "mandate_id": "mdt-nightly-quality",
  "policy_version": "20261207.120000-abcdef12",
  "rule": "denials_per_minute",
  "action": "contain",
  "observed": 5.0,
  "threshold": 5.0,
  "detail": "5 qualifying denials in 60s (last: policy_denied)",
  "action_taken": "run_suspended",
  "revocation_id": null
}
```

---

### 9.6 Boundary durability, reporter outbox, and rollout order (Phases 1, 2, 3, 5)

- **Shared SQLite database**: The boundary behavior guard tables (usage events/counters, qualifying denial strikes, `local_blocks`, `anomaly_outbox`) live inside the same SQLite database file as `EvidenceLog` (`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`).
- **Atomic single-transaction commit**: Under the local evidence/guard lock (holding **zero** remote connections and performing **zero** HTTP calls under lock):
  1. Re-verify replica freshness, `chain_problems`, bundle version, and standing policy inputs.
  2. Begin one SQLite transaction (`BEGIN IMMEDIATE`): re-evaluate pure behavior admission or qualifying strike logic against durable guard state, update usage/strikes/`local_blocks`/`anomaly_outbox`, seal the `DecisionRecord` with `_head_hash`, and insert into `records`.
  3. Commit (`COMMIT`). Only **after** commit succeeds may in-memory `_head_hash` and any in-memory guard caches be updated. Any SQLite error rolls back the transaction and raises `EvidenceWriteError` -> `evidence_unavailable` with zero dispatch and zero side effects.
- **Lock order**: take the evidence/guard lock first, then `replica.locked()`. Never take the guard lock while holding the replica lock (for example from an event-apply callback); retire `local_blocks` lazily at admission time instead. The opposite order deadlocks against step 1 above.
- **Startup readiness gating (`guard_unavailable`)**: On boundary startup or reopen, the guard validates/restores durable state (reconciling derived guard state against `records` if needed) before setting `ready = True`. While not ready (or if durable guard verification fails), steps `1`–`4` still take precedence, and any call passing `policy_unavailable` fails closed at step `4a` with `guard_unavailable` and adds **0** strikes.
- **Non-monotonic / clock-skew timestamp safety**: Rolling windows `(now - duration, now]` MUST query stored event timestamps (`event_at > now - duration` with explicit event-time indexing), never `position` or `rowid` insertion order. Background pruning MUST NOT delete rows newer than `min(now, max_seen_event_at) - max_window`, preserving recent events across backward NTP steps or out-of-order timestamps.
- **Lifetime retention rules**:
  - Rolling-minute / rolling-hour / same-op approval rows: retained at least for their window (`60 s` / `3600 s`) plus skew safety margin.
  - `calls_per_workflow` and `distinct_resources_per_workflow`: retained for the root grant's usable lifetime (until revoked or terminal/expired in `AuthorityState`).
  - `reads_per_operation`: retained through the parent operation credential's expiry (`op.exp`).
  - `calls_per_day`: retained through the UTC calendar day reset (`YYYY-MM-DD`).
  - `anomaly_outbox`: retained until `POST /v1/anomalies` returns HTTP `200`.
- **Flag reports** (Phase 4): when an enforced **allow** carries flags, the same transaction queues one `AnomalyReport(action="flag")` per `(tenant, run_id, boundary_id, feature, tool)` not reported before. `rule` is the flag's `feature`, `observed` and `threshold` are the flag's values (`1.0` and `0.0` for `unseen_tool`, whose tool name goes in `detail`). This is what turns a flag into an alert in `warpy anomalies`. Denied and observe-mode decisions queue none.
- **Retry-until-ack outbox reporter**: A background reporter thread ships unacknowledged `anomaly_outbox` rows using `BoundaryAssertion` auth and exponential backoff, retrying the **identical `anomaly_id` and payload** until HTTP `200` is received. A crash, restart, or lost HTTP response preserves the outbox row and re-sends idempotently. Terminal `403`/`409` responses are logged and quarantined from tight-loop retries without clearing `local_blocks`.
- **Local block retention**: `local_blocks` on `(tenant, run_id)` persist across crashes, restarts, and reporter outages. An originating boundary continues blocking the contained run (and its descendant chains on that boundary) locally even while disconnected from control. A `local_blocks` entry is retired only when the boundary's `AuthorityState` replica reflects `run.status == "suspended"` or an authoritative terminal run/grant state (`finished`, or revoked/expired root).
- **Per-instance quota scope**: Each gateway and data boundary enforces budgets independently (`boundary_id` is part of the accounting key). Two gateway replicas each configured with `calls_per_minute = 30` can collectively admit up to `60` calls/minute for one run. Document this explicitly in `OPERATOR_GUIDE.md` and release evidence.
- **Coordinated rollout and rollback order**:
  1. Upgrade `warpy-control` database schema and `warpy-control` binary first (`anomaly_reports`, `exchange_strikes`, `/v1/anomalies`, schedule and `children_per_workflow` checks).
  2. Verify control DB migration and `/healthz`.
  3. Upgrade gateway and data boundary binaries (gated by `guard_unavailable` until local guard migration/restoration completes).
  4. Lift readiness after boundaries synchronize and acknowledge current authority.
  5. Only then activate a bundle with a `behavior` section. Pre-behavior boundaries keep working against bundles without one ([§9.1](#91-scope-and-compatibility-phases-0-1-3-5)) but reject any bundle that has one and fail closed. Before downgrading binaries, activate a bundle without the section; older code cannot verify records that carry `policy_origin` or `behavior`.
  - **Mixed-version constraint**: An installation running mixed binaries (un-upgraded boundaries alongside upgraded control, or mixed gateway replicas) **cannot advertise full behavior enforcement coverage**.
  - **Rollback invariant**: Policy bundle rollbacks and binary downgrades **never reactivate** suspended runs, suspended mandates, or revoked grants.

---

### 9.7 Anomaly reporting API & control escalation (Phases 2, 3)

#### `POST /v1/anomalies` (`boundary` auth)

- **Authentication & sender binding**: Authenticated via `BoundaryAssertion` (`require_boundary`). Control verifies `report.boundary_id == caller_boundary_id` (`403 Forbidden` otherwise).
- **Relationship validation** (inside `Store.write()`): Control verifies `tenant` exists, `grant` exists, `run` exists, `grant.tenant == report.tenant`, `run.tenant == report.tenant`, `grant.run_id == report.run_id`, and `grant.root_id == report.workflow_id`. Any mismatch or missing reference rejects with **`403 Forbidden`** and records zero state changes.
- **Mandate derivation**: Control derives `mandate_id` authoritatively from `grant.mandate_id` (the boundary never supplies or overrides `mandate_id`).
- **Idempotency and conflict**:
  - If `anomaly_id` already exists in `anomaly_reports`:
    - Identical canonical `AnomalyReport` fields -> **`200 OK`** with `duplicate: true` and the stored outcome metadata (`action_taken`, `run_status`, `mandate_status`, `revocation_id`, `committed_at`), performing **0** additional actions or mandate strikes.
    - Any changed `AnomalyReport` field -> **`409 Conflict`**.
- **Action handling**:
  - `action == "flag"`: Persists `AnomalyRecord` with `action_taken="flagged"`. Never suspends runs or mandates and adds **0** mandate strikes.
  - `action == "contain"`:
    - Persists `AnomalyRecord` at `committed_at = now`.
    - If `run.status == "active"`, suspends `run` (`revocation.suspend_run`, emitting `run.updated` in the outbox); sets `action_taken="run_suspended"`. If `run` was already `suspended` (e.g., contained earlier by another boundary or operator), leaves `run` suspended with `action_taken="none"` unless mandate escalation occurs below.
    - **Mandate escalation** (`mandate_id is not None`): Resolves effective `escalate_mandate_after` from the tenant's active `PolicyBundle` (or built-in default `3`). Records the first containment `committed_at` per distinct `(tenant, mandate_id, run_id)` and counts **distinct `run_id`s** for `(tenant, mandate_id)` whose containment `committed_at` falls in rolling `(committed_at - 86400.0, committed_at]`. When `distinct_runs >= escalate_mandate_after` and `mandate.status == "active"`, calls `revocation.suspend_mandate(...)` inside the **same transaction** (marking mandate `suspended`, emitting `mandate.updated`, cascadingly revoking all active grants of that mandate with `grant.revoked`), and returns `action_taken="mandate_suspended"` with `revocation_id`. Resuming a mandate does not clear the window: one more contained run within 24 h of the earlier ones suspends it again (document in the operator guide).
- **Internal control exchange anomalies**: When a qualifying child exchange denial triggers containment on `parent.run_id` inside `POST /oauth/token`, control inserts an `AnomalyRecord` with `boundary_id="control"`, `decision_id=<exchange_id>`, `grant_id=parent.id`, `run_id=parent.run_id`, `workflow_id=parent.root_id`, `mandate_id=parent.mandate_id`, `action="contain"`, suspends `parent.run_id`, and executes the same rolling 24 h distinct-run mandate escalation inside `Store.write()`. Its other fields are: `anomaly_id = new_id(ids.ANOMALY)`; `<exchange_id> = new_id(ids.OPERATION)`, generated by control for the denied exchange; `rule="denials_per_minute"`; `observed` and `threshold` are the strike count and limit; `detected_at = committed_at`; `policy_version` is the active bundle's.
- **Clocks & latency accounting**: The **<= 30 s** suspension propagation target starts at control's durable `committed_at` and runs until every managed boundary acknowledges `seq >= event.seq`. **Detection-to-commit delay** (`committed_at - detected_at`) is tracked separately so reporter retries during network partitions do not obscure stream propagation latency.

#### `GET /v1/anomalies` (`op:viewer` auth)

- Query parameters: `tenant: str` (required explicit tenant isolation filter), optional `run_id: str | None = None`, `mandate_id: str | None = None`, `action: Literal["flag", "contain"] | None = None`, `limit: int = 1000` (clamped to `[1, 10000]`).
- Returns JSON array of `AnomalyRecord` objects ordered deterministically by `(committed_at, anomaly_id)` ascending.

---

### 9.8 Learned baselines, learner CLI, and runtime deviations (Phase 4)

- **Feature version and grouping**: `FEATURE_VERSION = "v1"` in `warpy.core.baseline`. Cohorts are grouped by `(tenant, purpose, purpose_version)` and evaluated per distinct root `workflow_id`.
- **Eligibility, verification, and deduplication**:
  - Verify evidence chains and checkpoints via `warpy-control` / `verify_chain` semantics before learning; fail closed on any tamper or verification failure.
  - **One tenant per call**: `learn` raises `ValueError` if the records span tenants, because its result is keyed by `"<purpose>@<version>"` only.
  - Deduplicate records by `record_id` (reordered or duplicated deliveries leave outputs identical).
  - Include ONLY records with `boundary == "gateway"` and `enforced == True` (excludes global `mode="observe"` records and data-boundary records) belonging to **completed workflows** (excluding workflows whose start precedes the export `since` boundary or whose latest activity falls inside the incomplete trailing window `until - trailing_window_seconds` with default `trailing_window_seconds = 3600.0`, unless explicitly closed by terminal run/grant state).
- **Six v1 workflow features** (for multi-instance fixtures, compute per enforcement accounting key first, then take the workflow peak; count each eligible workflow once toward `sample_count`):
  1. `calls_per_minute`: max count of admitted (`verdict == "allow"`) gateway calls in any `(t - 60.0, t]` sliding window per `(run_id, boundary_id)`.
  2. `calls_per_workflow`: max total admitted (`verdict == "allow"`) gateway calls per `boundary_id` in the workflow.
  3. `distinct_resources_per_workflow`: max count of distinct non-null `resource` strings across admitted gateway calls per `boundary_id` in the workflow.
  4. `denials_per_minute`: max count of qualifying denials (`verdict == "deny"` and `is_qualifying_denial(...)`) in any `(t - 60.0, t]` sliding window per `(run_id, boundary_id)` (respecting the first-`approval_required`-per-`(tenant, run_id, op_hash)`-per-minute exemption).
  5. `tool_calls_per_hour`: for each tool `T = action`, max count of admitted calls to `T` in any `(t - 3600.0, t]` sliding window per `(run_id, boundary_id)`.
  6. `seen_tools`: sorted union of distinct `action` (`"server/tool"`) values across admitted gateway calls in the cohort.
- **Nearest-rank p99 and support rules**:
  - Require `N >= min_samples` (default `50`) distinct eligible completed workflows per `(tenant, purpose, purpose_version)` cohort; `N < min_samples` (e.g. `49`) produces **no** `BaselineEntry`.
  - For sorted ascending sample values `v[0..N-1]`, nearest-rank index (1-based) is `k = math.ceil(0.99 * N)`, yielding `float(v[k - 1])`.
  - **Per-feature zero / low-support handling**:
    - For `tool_calls_per_hour[T]`, `support = count(eligible workflows in cohort with >= 1 call to T)`. Record `tool_samples[T] = support`. Only include `T` in `p99.tool_calls_per_hour` (and evaluate numeric ratio checks for `T`) when `support >= min_samples`; low-support tools remain listed in `seen_tools` so invoking them does not raise `unseen_tool`.
    - Any feature with `p99 == 0.0` (such as `denials_per_minute` when healthy runs had 0 denials) is ineligible for ratio flagging and learned denial: a zero p99 or insufficient coverage **never** causes an immediate denial.
- **Runtime deviation evaluation (`deviations`)**:
  - **What `observed` counts**: `UsageSnapshot` holds committed counts that exclude the candidate. For usage features, `observed` includes it (`count + 1`; distinct resources add `0` when `resource_seen`). For `denials_per_minute`, `observed` is the earlier qualifying denials, because the candidate is not yet a denial. The same definition applies to `BehaviorAnnotation.observed` for declared limits.
  - **Every eligible feature is reported**: all features over threshold flag, not only the first. **Flag order** is `unseen_tool`, `calls_per_minute`, `calls_per_workflow`, `distinct_resources_per_workflow`, `denials_per_minute`, `tool_calls_per_hour`. When several features exceed learned deny thresholds, the first in this order sets `limit` and `limit_source`.
  - **Flag-only default**: Evaluates only against an approved `BaselineEntry` for `f"{purpose}@{purpose_version}"`.
    - **Unseen tool**: An authorized tool not in `baseline.seen_tools` emits `BehaviorFlag(feature="unseen_tool", kind="unseen_tool", observed=tool, tool=tool)` and allows dispatch.
    - **Numeric ratio flag**: For each eligible feature (`p99 > 0.0`, and for `tool_calls_per_hour` also `tool_samples[tool] >= min_samples`), when candidate `observed > flag_ratio * p99` (strictly greater; `observed == flag_ratio * p99` does not flag), emits `BehaviorFlag(feature=..., kind="ratio_exceeded", ...)`. Flags are recorded on `DecisionRecord.behavior.flags` and never suspend runs or add strikes.
  - **Opt-in learned denial**: Requires ALL of:
    1. Explicit feature key in `behavior.deviation.deny_floors` with reviewed `floor > 0`,
    2. Eligible baseline (`p99 > 0.0`, `sample_count >= min_samples`, and `tool_samples >= min_samples` for `tool_calls_per_hour`),
    3. Matching `declared_cap is not None` for that runtime scope,
    4. Documented held-out validation replay in the governance PR before `apply -> approve`.
    Effective threshold = `min(declared_cap, max(reviewed_floor, deny_ratio * p99))`, rounded down to an integer (counts are integers, so this changes no verdict). When `observed > threshold`, denies with `reason="behavior_limit"`, `rule="learned_deny"`, `limit=threshold`, `limit_source=f"learned:{feature}"`, adding 1 qualifying strike.
- **Learner CLI (`warpy behavior learn --since 14d --file PATH`)**:
  - Fetches tenant export (`GET /v1/evidence/export?tenant=...`), verifies chains/checkpoints locally, parses `--since` duration (`<N>d|h|m|s`, rejecting invalid/non-positive durations), filters locally, drops observe-mode (`enforced=False`) and incomplete-window workflows, reports sample sizes, time range, export coverage notes, and dropped workflow counts, and atomically updates **only** `behavior.baselines` in `--file PATH`, preserving all other sections. Never activates a bundle directly; operators promote via `warpy plan`, `warpy apply`, and `warpy approve` (distinct approver).

---

### 9.9 Qualification targets and acceptance requirements (Phase 5)

- **Latency gates**:
  - Incremental behavior-guard overhead p95 **`< 1 ms`** (measured under `bench/` comparing identical workloads with behavior guard enabled vs baseline enforcement).
  - Full added authorization latency p95 **`<= 50 ms`** across gateway and data boundary.
- **Propagation gate**:
  - Worst elapsed time **`<= 30 s`** from control's durable commit (`committed_at` on `POST /v1/anomalies`, `POST /v1/runs/{id}/suspend`, or `POST /v1/mandates/{id}/suspend`) until every managed boundary rejects new affected work (measured alongside boundary clock uncertainty and separate `committed_at - detected_at` reporting latency).
- **Load, restart, partition, and quota probes**:
  - Verify `local_blocks`, usage counters, strikes, and `anomaly_outbox` survive crash/restart around local commit, report send, and lost acknowledgment.
  - Verify isolated reporter outage keeps local blocks active while preserving unaffected healthy runs.
  - Demonstrate and document the two-instance quota effect (2 gateway replicas with `calls_per_minute=30` admitting up to 60 calls/minute).
- **Live acceptance suite (`tests/reference/` marked `@pytest.mark.acceptance`, executed via `warpy test acceptance`)**:
  - Runaway run contained on 5th qualifying denial and replicated within `<= 30 s` to both gateway and data boundaries (blocking parent and delegated child while leaving Dev's healthy run unaffected).
  - 4th **distinct authorized case** rejected with `behavior_limit` (`distinct_resources_per_workflow=3`) using a test-specific mandate/fixture permitting 4 cases (note: shipped `mdt-nightly-quality` permits only `C-184`, `C-185`, `C-200`, so a 4th case there yields `out_of_scope`).
  - Mandate exchange just outside `active_hours_utc` (`invalid_grant`, 0 runs/grants/strikes).
  - Valid pre-issued operation credential crossing the `active_hours_utc` boundary (rejected at data boundary / `check_before_read` with `behavior_limit`, `rule="active_hours_utc"`, 0 strikes).
  - Confirm **0 backend receipts/dispatches** on deny, full evidence verification (`warpy evidence verify`), unaffected concurrent run, and policy rollback preserving run/mandate suspension and revoked grants.

---

### 9.10 Normative Phase 0 test vectors (Phases 1–5)

#### Vector 1: Sliding minute 30 / 31 / 35 (+ 36 local containment, 37 post-replication `grant_inactive`)

- **Inputs**: Tenant `acme`, gateway `gateway-1`, active run `run_v1` with active grant `grt_v1` (`claim-review@3`, scope `tools=["claims/*"]`, `resources=["case:C-184"]`, `recipients=["agent"]`). Effective defaults: `calls_per_minute=30`, `denials_per_minute=5`, `calls_per_workflow=500`, `distinct_resources_per_workflow=25`. Fixed base clock `t0 = 1764800000.0`.
- **Sequence & expected verdicts**:
  - Calls `1..30` (`claims/get_claim`, `{"case_id": "C-184"}` at `t0 + 0.001 * i`):
    - **ALLOW** (`verdict="allow"`, `reason="allowed"`, `dispatch=True`). Usage after call 30: `calls_in_minute=30`, `calls_in_workflow=30`, `distinct_resources=1`, `denials_in_minute=0`.
  - Calls `31..34` (same minute `t < t0 + 60.0`):
    - **DENY** (`verdict="deny"`, `reason="behavior_limit"`, `behavior.rule="calls_per_minute"`, `behavior.observed=31`, `behavior.limit=30`, `behavior.strike_added=True`, `behavior.denial_count=1..4`, `behavior.denial_limit=5`, `behavior.containment=None`).
  - Call `35` (same minute):
    - **DENY** (`verdict="deny"`, `reason="behavior_limit"`, `behavior.rule="calls_per_minute"`, `behavior.observed=31`, `behavior.limit=30`, `behavior.strike_added=True`, `behavior.denial_count=5`, `behavior.denial_limit=5`, `behavior.containment={"anomaly_id": "anm_...", "run_id": "run_v1", "action": "local_contain", "triggered_rule": "calls_per_minute", "denial_count": 5, "denial_limit": 5, "contained_at": ...}`). Durable `local_blocks` + `anomaly_outbox` (`rule="denials_per_minute"`, `action="contain"`, `observed=5`, `threshold=5`) committed atomically with `DecisionRecord`.
  - Call `36` (before control's `run.updated` suspension replicates to `gateway-1`):
    - Step `4b` hits local block -> **DENY** (`reason="behavior_limit"`, `behavior.rule="local_containment"`, `behavior.strike_added=False`, `behavior.containment=<same ContainmentInfo>`). **0** additional strikes; **0** duplicate anomaly reports.
  - Call `37` (after control commits `run.status="suspended"` and replica applies `run.updated`):
    - Step `3` (`chain_problems`) fails before step `4b` -> **DENY** (`reason="grant_inactive"`, `behavior=None`, **0** strikes).

#### Vector 2: Legitimate Ranger policy denial vs. PDP outage / stale revision / missing identity

- **Inputs**: Active run `run_v2` passes steps `1..8a` for `claims/approve_payment` (or `claims/get_claim`) on `gateway-1`.
- **Cases**:
  - **2a (Legitimate policy refusal)**: PDP returns HTTP `200` with `decision="DENY"` -> `AccessResult(allowed=False, origin="policy_denied")` (or `"deployment_denied"` if subject allowed and deployment denied). `DecisionRecord` has `verdict="deny"`, `reason="policy_denied"` (or `"deployment_denied"`), `policy_origin="policy_denied"` (or `"deployment_denied"`), `behavior.strike_added=True`, `behavior.denial_count=1`. Five such attempts within 60 s trigger local containment on attempt 5 while preserving primary `reason="policy_denied"` and setting `behavior.containment`.
  - **2b (PDP timeout)**: PDP raises `httpx.ReadTimeout` -> `AccessResult(allowed=False, origin="pdp_timeout")`. `DecisionRecord` has `verdict="deny"`, `reason="policy_denied"`, `policy_origin="pdp_timeout"`, `behavior.strike_added=False`, `behavior.denial_count=0`. Ten timeouts within 60 s add **0** strikes and trigger **0** containments.
  - **2c (Unreachable / invalid reply / stale revision / missing identity)**:
    - `httpx.ConnectError` -> `policy_origin="pdp_unreachable"`
    - Malformed JSON / `requestId` mismatch / missing permission -> `policy_origin="pdp_invalid_reply"`
    - `policy.version != bundle.ranger_policy_versions[policy_id]` -> `policy_origin="pdp_stale_revision"`
    - Missing principal or mandate in `AuthorityState` -> `policy_origin="missing_identity"`
    - All fail closed with `verdict="deny"`, `reason="policy_denied"`, exact `policy_origin`, `behavior.strike_added=False`, and **0** containments.

#### Vector 3: Two concurrent final-slot requests (#30 allow vs. #31 `behavior_limit`)

- **Inputs**: Run `run_v3` on `gateway-1` has `calls_in_minute=29` (`calls_per_minute=30`) and `denials_in_minute=0`. Two concurrent valid requests `R_A` and `R_B` (`claims/get_claim`, `case_id="C-184"`) enter `ToolDecider.decide` simultaneously.
- **Expected execution**:
  - Both observe `29 < 30` at pre-Ranger step `8a` and both receive Ranger `ALLOW`.
  - At step `11` (serialized SQLite write transaction):
    - First acquirer (`R_A`): re-evaluates `29 < 30`, consumes slot `30`, commits `DecisionRecord(verdict="allow", reason="allowed")`, and dispatches upstream.
    - Second acquirer (`R_B`): re-evaluates committed state `30 >= 30`, denies admission, commits `DecisionRecord(verdict="deny", reason="behavior_limit", behavior={rule: "calls_per_minute", observed: 31, limit: 30, strike_added: True, denial_count: 1, denial_limit: 5})`, returns JSON-RPC `-32003` (`behavior_limit`), and executes **0** upstream dispatches.
- **Postcondition**: `calls_in_minute == 30`, `denials_in_minute == 1`, total upstream dispatches == `1`.

#### Vector 4: Data boundary charges (`reads_per_operation=3`, 1 tool + 2 reads, 4th read `behavior_limit`, rechecks add 0)

- **Inputs**: Default `reads_per_operation=3`. Run `run_v4` executes `claims/get_claim(case_id="C-184")` (`op_1`) on `gateway-1`, then `POST /v1/read` (`dataset="claims", key="C-184", fields=["case_id", "claimant_name"], destination="agent"`) on `claims-data-1` using `op_1`'s operation credential.
- **Sequence & expected verdicts**:
  - Gateway `op_1`: **ALLOW**. Consumes **1** gateway `calls_per_minute`, **1** `calls_per_workflow`, **1** `distinct_resources_per_workflow` (`case:C-184`), **0** `reads_per_operation`.
  - Data read 1 & read 2 (including `check_before_read` and Trino callback rechecks): both **ALLOW** (`200`). Data counter for `(acme, gateway-1, op_1, claims-data-1)` = `2`; rechecks add **0**. Gateway counters remain unchanged (`1` call, `1` resource).
  - Data read 3: **ALLOW** (`200`). Data counter = `3` (`== cap`); rechecks add **0**.
  - Data read 4: **DENY** (`403`), `reason="behavior_limit"`, `rule="reads_per_operation"`, `observed=4`, `limit=3`, `strike_added=True`, `denial_count=1` on `(acme, run_v4, claims-data-1)`, **0** Trino executions.

#### Vector 5: Anomaly reporting (`200` duplicate, `200` second-boundary 1 mandate strike, `409` mutated, `403` forged)

- **Inputs**: Tenant `acme`, mandate `mdt-nightly-quality` (`escalate_mandate_after=3`), active run `run_m1` under grant `grt_m1` (`root_id="grt_m1"`, `mandate_id="mdt-nightly-quality"`), registered boundaries `gateway-1` and `claims-data-1`.
- **Sequence & expected responses**:
  - **5a (`gateway-1` reports `anm_1`)**: `POST /v1/anomalies` with `boundary_id="gateway-1"`, `run_id="run_m1"`, `grant_id="grt_m1"`, `workflow_id="grt_m1"`, `action="contain"`, `rule="denials_per_minute"`, `observed=5`, `threshold=5` -> **`200 OK`**, `duplicate=False`, `action_taken="run_suspended"`, `run_status="suspended"`, `mandate_status="active"`, `revocation_id=null`. Mandate rolling-24h distinct-run count = **1** (`{"run_m1"}`).
  - **5b (Duplicate retry of `anm_1` from `gateway-1` with identical payload)** -> **`200 OK`**, `duplicate=True`, `action_taken="run_suspended"`, `run_status="suspended"`, `mandate_status="active"`. Mandate distinct-run count remains **1**.
  - **5c (Second boundary `claims-data-1` contains same `run_m1` with `anm_2`)**: `POST /v1/anomalies` authenticated as `claims-data-1` with `boundary_id="claims-data-1"`, `run_id="run_m1"`, `grant_id="grt_m1"`, `workflow_id="grt_m1"`, `action="contain"` -> **`200 OK`**, `duplicate=False`, `action_taken="none"` (run already suspended), `run_status="suspended"`, `mandate_status="active"`. Mandate distinct-run count remains **1** (`{"run_m1"}`). Subsequent containments of two *other* distinct runs `run_m2` and `run_m3` under `mdt-nightly-quality` within 24 h of `run_m1`'s `committed_at` escalate on the 3rd distinct run to `action_taken="mandate_suspended"`, `mandate_status="suspended"`, and non-null `revocation_id`.
  - **5d (Mutated retry of `anm_1`)**: `gateway-1` sends `anm_1` with `observed=6` (or changed `detail`) -> **`409 Conflict`**.
  - **5e (Forged relationship / boundary spoof)**: `gateway-1` sends `anm_3` with `boundary_id="claims-data-1"`, OR with `run_id="run_other"`, OR `workflow_id="grt_other"`, OR `tenant="globex"` -> **`403 Forbidden`**, nothing stored.

#### Vector 6: Phase 4 shared learning vector (50 workflows -> `p99=4`, calls 6 / 7 / 12 / 13)

- **Learner input**: 50 distinct eligible completed workflows (`wf_01`..`wf_50`) for `(acme, claim-review, 3)`, all `boundary="gateway"`, `enforced=True`, completed outside the trailing incomplete window:
  - `wf_01`..`wf_49`: `calls_per_minute=2`, `calls_per_workflow=2`, `distinct_resources_per_workflow=1`, `denials_per_minute=0`, `tool_calls_per_hour={"claims/get_claim": 2}`, `seen_tools=["claims/get_claim"]`.
  - `wf_50`: `calls_per_minute=4`, `calls_per_workflow=4`, `distinct_resources_per_workflow=1`, `denials_per_minute=0`, `tool_calls_per_hour={"claims/get_claim": 4}`, `seen_tools=["claims/get_claim"]`.
- **Learner expected output**:
  - With only `49` workflows (`wf_01`..`wf_49`): `learn()` returns `{}` (`49 < min_samples=50`).
  - With all `50` workflows: `ceil(0.99 * 50) = 50` (sorted item 50) -> `baselines["claim-review@3"]`:
    - `feature_version="v1"`, `sample_count=50`
    - `p99 = {"calls_per_minute": 4.0, "calls_per_workflow": 4.0, "distinct_resources_per_workflow": 1.0, "denials_per_minute": 0.0, "tool_calls_per_hour": {"claims/get_claim": 4.0}}`
    - `seen_tools = ["claims/get_claim"]`, `tool_samples = {"claims/get_claim": 50}`
  - Shuffling input order or duplicating any `record_id` produces the exact same `BaselineEntry`.
- **Runtime inputs**: one new single-run workflow on one gateway makes 13 `claims/get_claim(case_id="C-184")` calls within 60 s under that baseline. Call `n` therefore has `observed=n` for `calls_per_minute`, `calls_per_workflow` and `tool_calls_per_hour`, and `observed=1` for `distinct_resources_per_workflow`.
- **Runtime evaluation expected outputs** (`declared_cap=30` for `calls_per_minute`, `flag_ratio=1.5`, `deny_ratio=3.0`, `flag_threshold = 1.5 * 4.0 = 6.0`, `floor=8`, `learned_deny_threshold = min(30, max(8, 3.0 * 4.0)) = 12`). From call 7 on, all three eligible features that exceed the threshold flag, in [§9.8](#98-learned-baselines-learner-cli-and-runtime-deviations-phase-4) flag order: `calls_per_minute`, `calls_per_workflow`, `tool_calls_per_hour` (`tool="claims/get_claim"`). `distinct_resources_per_workflow` (`1 <= 1.5`) and `denials_per_minute` (`p99 == 0.0`) do not flag.
  - **Flag-only (`deny_floors={}`)**:
    - Call `6`: **ALLOW**, `flags=[]` (at flag threshold `6.0`).
    - Call `7`: **ALLOW**, the 3 flags above, each `kind="ratio_exceeded", observed=7.0, baseline=4.0, threshold=6.0, ratio=1.75`.
    - Call `12`: **ALLOW**, the same 3 flags with `observed=12.0, ratio=3.0`.
    - Call `13`: **ALLOW**, the same 3 flags with `observed=13.0, ratio=3.25` (allowed under `declared_cap=30`).
  - **Opt-in learned denial (`deny_floors={"calls_per_minute": 8}`)**:
    - Call `6`: **ALLOW**, `flags=[]`.
    - Call `7`: **ALLOW**, the same 3 flags.
    - Call `12`: **ALLOW**, the same 3 flags (`calls_per_minute` is at its learned deny threshold `12`).
    - Call `13` (`observed=13 > 12`): **DENY**, `verdict="deny"`, `reason="behavior_limit"`, `behavior.rule="learned_deny"`, `behavior.observed=13`, `behavior.limit=12`, `behavior.limit_source="learned:calls_per_minute"`, `behavior.strike_added=True`, with the same 3 flags attached. `calls_per_workflow` and `tool_calls_per_hour` have no floor, so they stay flag-only.
  - **Zero-p99 & unseen tool checks**:
    - Because `p99.denials_per_minute == 0.0`, qualifying denials never trigger an immediate learned denial even if `"denials_per_minute"` were configured in `deny_floors`.
    - An authorized call to `claims/read_documents` (not in `seen_tools`) emits `BehaviorFlag(feature="unseen_tool", kind="unseen_tool", observed="claims/read_documents", tool="claims/read_documents")` and **ALLOWS** dispatch.
