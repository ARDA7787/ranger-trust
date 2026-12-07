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
depth and children caps) → `invalid_grant`.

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
Scope = `mandate.scope` (optionally narrowed). `sub = "mandate:<id>"`, `mandate_id` set,
`expires_at = now + mandate_ttl_seconds`.

### 3c. Delegation: child grant (`...:grant`)

`subject_token` is the parent's grant JWT; `actor_token` is the CHILD deployment's assertion.

1. Parent token valid; parent chain usable (`AuthorityState.chain_problems` semantics); same tenant as the child deployment (cross-tenant → `invalid_grant`).
2. Ranger PDP allows delegation: `AccessRequest(service="agent-tools", user=<parent deployment>, resource={"tenant": t, "server": "*", "tool": "*"}, access="delegate", context={"target_deployment": <child deployment>})`. An unavailable or unverified PDP decision is a denial. The bundle's declaration of delegation capability is a scope hint; Ranger decides the exact handoff.
3. Caps: child depth ≤ `grant_defaults.max_depth`; parent's active children < `parent.scope.max_children`; active grants in the root's tree < `grant_defaults.max_active_descendants`.
4. `child.scope = narrow(parent.scope, requested)`; `expires_at = min(parent.expires_at, now + ttl_seconds)`.
5. New child run with `parent_run_id = parent.run_id`. Token `act = {sub: child_dep, run: child_run, act: <parent token act>}`.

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
| `POST /v1/routes` | op:responder | `{"id", "tenant", "kind": "gateway|direct|queue|job", "target", "credential", "coverage": "enforced|observable|unknown", "evidence"}` |
| `GET /v1/routes?tenant=` | op:viewer | list |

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

### Gateway decision pipeline (order matters; first failure wins)

| # | Check | Deny reason |
|---|---|---|
| 1 | Grant JWT signature, `typ`, `aud=warpy-gateway`, expiry | `invalid_token` (also record a sighting) |
| 2 | Replica lease is fresh | `stale_authority` |
| 3 | `chain_problems(grant_id)` is empty (grant + ancestors active and unexpired; runs, deployments, subject/mandate, purpose version active; same tenant) | `grant_inactive` |
| 4 | Active bundle exists for the tenant | `policy_unavailable` |
| 5 | Tool `{server}/{name}` exists in the bundle | `unknown_tool` |
| 6 | Arguments match the manifest: required present, no unknown names, types right. Canonicalize (RFC 8785), fill `resource` from the template and `recipient` from `recipient_arg` (else `default_recipient`) | `bad_arguments` |
| 7 | `call_problems(scope, ...)` empty for the grant AND every ancestor | `out_of_scope` |
| 8 | Purpose (bundle) lists the tool and the recipient | `purpose_mismatch` |
| 9 | Policy engine, two requests: subject (`user` = principal ID, or mandate ID for mandates; `groups` = principal groups, or `[department]`) and deployment (`user` = deployment ID, `groups = ["deployments"]`). Both: `service="agent-tools"`, `resource={"tenant", "server", "tool"}`, `access="invoke"`, `context={"purpose", "purpose_version", "deployment", "recipient"}` | `policy_denied` (subject) / `deployment_denied` |
| 10 | `risk == "high"` → `state.approvals[op_hash]` exists and is unexpired. `op_hash = digest({"tenant", "grant_id", "tool", "args"})` | `approval_required` |
| 11 | Write the DecisionRecord durably (SQLite, `synchronous=FULL`) | if this write fails: return `evidence_unavailable`, never dispatch |

Deny decisions are written too (steps 1–10), so the evidence holds every verdict.
Then on allow: mint the operation credential, dispatch, write outcomes
(`dispatched`, then `confirmed` / `failed` / `outcome_unknown` after a 30 s upstream timeout).

`request_digest = digest({"tool", "args", "resource", "recipient"})`.

**Observe mode** (`mode="observe"`): run the same pipeline, record the verdict with
`enforced=false`, and return the proposed verdict without dispatch. `warpy observe report`
reads these records.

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

`403`: `{"error": "denied", "reason": "<code>", "detail": "...", "read_operation_id": "op_..."}`.

### Data decision pipeline

| # | Check | Deny reason |
|---|---|---|
| 1 | Operation credential: signature (boundary JWKS), `typ`, `aud` contains `claims-data`, expiry; issuer is a registered gateway | `invalid_credential` |
| 2 | Replica lease fresh | `stale_authority` |
| 3 | `chain_problems(op.grant_id)` empty, using ONLY the grant in this credential | `grant_inactive` |
| 4 | Active bundle for the tenant | `policy_unavailable` |
| 5 | The read matches what the tool was approved for: `op.tool` has a `reads` entry for `dataset`; `key == op.args[key_arg]`; `fields ⊆ mapping.fields`; `destination == op.recipient` | `read_mismatch` |
| 6 | Dataset not in the purpose's `denied_datasets` | `dataset_denied` |
| 7 | `"<resource_type>:<key>"` fits the scope of the grant and every ancestor | `out_of_scope` |
| 8 | Policy engine, subject + deployment requests: `service="agent-data"`, `resource={"tenant", "dataset"}`, `access="select"`, same context as the gateway | `policy_denied` / `deployment_denied` |
| 9 | Durable DecisionRecord write (`boundary="data"`, new read `operation_id`, `parent_operation_id = op.operation_id`, `workflow_id` = root grant ID) | `evidence_unavailable` |

Restrictions on allow: `{"rows": ["case:C-184"], "columns": fields, "masks": {col: mask}}`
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
| control | `warpy.control.settings.ControlSettings` (`database_url`, `issuer_key_pem: str \| None`, `operator_tokens: dict[str, {"name", "role"}]`, `heartbeat_seconds=1.0`); `warpy.control.app.create_app(settings) -> FastAPI` |
| enforce | `warpy.enforce.replica.Replica(control_url, boundary_id, key_pem, lease_seconds=10.0)` with `.start()`, `.stop()`, `.sync_once()`, `.state: AuthorityState`, `.is_fresh() -> bool`, `.checkpoint() -> AuthorityCheckpoint`; `warpy.enforce.evidence_log.EvidenceLog(path)` with `.write(record) -> DecisionRecord`, `.add_outcome(outcome)`, `.start_exporter(control_url, auth)`; `warpy.enforce.gateway.GatewaySettings`, `create_gateway_app(settings) -> FastAPI`; `warpy.enforce.data.ReadDecider`; `warpy.enforce.auth.boundary_assertion(boundary_id, key_pem) -> str` |
| ranger | `warpy.ranger.compiler.load_governance(path) -> dict`, `compile_bundle(gov, version=None) -> PolicyBundle`, `compile_ranger_policies(bundle) -> dict[str, list[dict]]`, `diff_bundles(old, new) -> list[str]`; `warpy.ranger.admin.RangerAdmin(url, username, password)` with `apply(bundle)`, `drift(bundle) -> list[str]`; `warpy.ranger.pdp.RangerPdpClient(url)` with `authorize(bundle, requests) -> list[AccessResult]` |
| sdk | `warpy.sdk.GovernedRun` (`start(...)`, `start_mandate(...)`, `call_tool(tool, args, operation_id=None)`, `delegate(deployment_id, key_pem, scope=None) -> GovernedRun`, `finish()`); `warpy.sdk.ToolDenied` exception (`reason`, `operation_id`, `op_hash`); `warpy.sdk.langgraph` helpers |
| reference | `warpy.reference.claims.{business, mcp_server, data_service}.create_app(...)`, `warpy.reference.claims.seed`, `warpy.stack.start_stack(base_dir, ports=None) -> Stack` (`.urls`, `.tokens`, `.stop()`, keys for seeded deployments) |
| cli | `warpy.cli.main:app` (Typer) |

---

## 8. Stable reason codes

`invalid_token`, `invalid_credential`, `stale_authority`, `grant_inactive`,
`policy_unavailable`, `unknown_tool`, `bad_arguments`, `out_of_scope`,
`purpose_mismatch`, `policy_denied`, `deployment_denied`, `approval_required`,
`evidence_unavailable`, `read_mismatch`, `dataset_denied`, `upstream_error`.
Tests assert on these strings; never rename them.
