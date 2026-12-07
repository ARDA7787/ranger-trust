# Warpy — open-source AI agent governance on Apache Ranger (design + build plan)

## Supported integration

Apache Ranger is the standing policy engine. Ranger PDP authorizes tool calls,
delegation, and standing data eligibility. Trino's native Ranger plugin authorizes
queries and applies row filters and masks. PostgreSQL stores grant state, read
bindings, and claims data. Keycloak authenticates the reference users.

Warpy checks the exact grant and its ancestors at both boundaries and writes the
decision before executing. The data service issues a signed, expiring Trino user
identity for that read. Policy rollout pauses the affected routes until Ranger
and Trino have verified the approved revision. GitHub Actions runs the reference
demo and acceptance suite. Hardware qualification measures the release gates.

## The decision Warpy must make

> Can agent A, acting for human H, for purpose P, call tool T or read data D now?

Every protected invocation or read must have an enforceable allow or deny decision before it can proceed. The gateway decides tool invocations. The data boundary decides each underlying protected read, including reads made by an allowed tool.

| Question | Evidence the decision requires |
|---|---|
| Which agent? | Verified tenant, deployment, version, and run. A delegated child needs a verified run identity and its own narrowed grant. An integration that can verify only the host reports host-level attribution. |
| Acting for whom? | The authenticated human whose current rights and task grant apply. Unattended work uses its own active, sponsor-approved mandate. |
| For what purpose? | An active purpose version bound to the task by a trusted business system. Verify the issuer, subject, resource, and validity of the assertion. |
| Which tool call or read? | The exact action, resource, canonical arguments or structured read specification, and destination. Apply the intersection of the subject's rights, deployment permissions, the presented grant and its ancestors, purpose policy, and target policy. Enforce required approvals, row filters, field masks, and destination restrictions. |
| Can it proceed now? | At execution, verify current authority using a live check or a valid, bounded freshness lease. Recheck queued work when it runs and streaming work at documented checkpoints. Deny if required evidence is stale, missing, or unenforceable. |

Each boundary durably records the verdict, reason, restrictions, grant ID, authority checkpoint, policy version, and operation ID before execution. A tool verdict and a data-read verdict have separate decision records. Link them to the same workflow and attach the target's receipt when available. Reserve enforced verdicts for routes with verified enforcement coverage.

## Context

The PRD (`Enterprise_AI_Agent_Governance_PRD-2.pdf`, 30 Nov 2026) describes a common situation: a platform team runs **one shared AI agent that many employees use through one technical account**. With that setup, nobody can say whose authority a tool call carried. You can't revoke one person's access without breaking everyone else's. The audit trail can't be joined across the IdP, the gateway and the database.

Existing tools each cover one piece. An IdP authenticates Maya, a gateway logs tool calls, and a database enforces row access. **Nothing carries the correct authority between those systems, withdraws it at every boundary, and joins the evidence.** That integration, plus reproducible failure tests, is the open-source deliverable.

**Release criterion:** an independent team can (1) replace one shared production credential on a named route, (2) revoke one user's delegation without affecting others, and (3) reconstruct the outcome from its own records.

**Decisions made with the user:** Python 3.13 end to end, with no Go. The first runtime adapter is LangGraph. The first milestone is the full PRD pilot (tool layer + data layer). The operator surface in v1 is CLI + REST API only. Ranger, Trino and Keycloak run as containers, so nobody maintains their Java code. Working name: **warpy**.

---

## 1. The PRD, distilled

### The reference case

Maya and Dev both use the same claims assistant deployment, and an overnight scheduler uses it too. Maya's run delegates to a document-reading specialist.

- **Maya withdraws her delegation:** her fresh work, her queued work and her specialist are all rejected. Dev and the overnight job keep working.
- **The deployment itself is compromised:** an operator suspends all three runs.

### Core objects

Each of these has a distinct ID.

| Object | Meaning |
|---|---|
| Tenant | Isolation boundary for identities, policies, grants and evidence. Cross-tenant delegation is rejected. |
| Principal | An authenticated person or workload. |
| Definition → Version → Deployment → Run | A run is one execution of a specific deployed version. |
| **Grant** | A revocable binding of subject + actor + scope + purpose + expiry. It forms a tree, because children come from delegation. |
| Mandate | A sponsor-approved standing authority for unattended work, with a purpose, limits and a review date. |
| Credential | A token conveying a grant to one recipient (one audience). |
| Sighting | Observed activity that can't yet be attributed. |
| Purpose | A tenant-owned, versioned catalog entry. **A prompt can request a purpose. Only a trusted business system can bind one**, to a subject, a resource and a grant. |

### The invariants the system must enforce

1. **Allow only if all five agree:**
   - the subject's current rights,
   - the deployment's allowed actions,
   - the grant and all its ancestors,
   - the purpose,
   - the target's policy.

   The decision is bound to the canonical arguments, the resource, the recipient and the restrictions. An explicit deny, or a restriction that can't be enforced, stops dispatch.
2. **Delegation only narrows.** The parent needs permission to delegate. The child gets the parent's remaining scope and lifetime or less, plus an audience-bound credential. Depth, number of active descendants and total work are capped. Two callers can't pool grants through one specialist.
3. **Revocation cascades** to all descendants, and every protected boundary enforces it. Queued work is re-authorized when it executes.
4. **Fail closed.** When no current trusted verdict is available, the answer is deny. A local evaluator may keep going only within a bounded *freshness lease*. Recovery never restores a revoked grant.
5. **Evidence is unsampled.** The enforcement boundary writes a decision record durably before dispatching a tool call or executing a protected read. Track denied, allowed, dispatched, confirmed, failed, and outcome unknown. Link a tool decision, its data decisions, and downstream receipts by operation IDs. Missing receipts stay visible.
6. **Coverage is honest.** Each route and operation is marked *enforced*, *observable* or *unknown*. A connector that lacks a control downgrades coverage. Policy that requires a missing control blocks the operation.

### Two targets

- **Latency:** at most 50 ms added at p95 per protected action.
- **Revocation:** at most 30 s from durable revocation until every managed boundary rejects.

### Out of scope

Prompt-injection detection, behavior scoring, exhaustive discovery, attribution behind indistinguishable shared credentials, and guaranteed cancellation of committed external actions.

---

## 2. Key design decisions (and why)

| # | Decision | Rationale |
|---|---|---|
| D1 | **Ranger holds standing policy. warpy holds per-task grants.** | Ranger is excellent at "who or what may do which action on which resource, under which conditions", and at row filters and masks. Its policies and userstore reach plugins by **polling**, so it must never be the revocation path. Grants are dynamic, short-lived and tree-shaped, so they live in warpy's grant service with a push stream. |
| D2 | **Ranger is the preferred standing policy engine for both layers.** Evaluate its PDP for tools and its built-in Trino plugin for data. The data boundary also needs a gate that verifies the exact read and its grant. | One Ranger Admin can publish standing policy to both components. Verify which version each component has activated. Phase 0 keeps the tool engine bake-off and requires a separate proof of grant isolation at the data boundary before selecting the integration. |
| D3 | **Policy as code.** Compile `governance.yaml` (purposes, tools, data mappings, mandates, high-risk actions) to the selected tool and data policies. Stamp both outputs with the bundle version. | `warpy plan` shows the proposed changes and `warpy apply` publishes an approved bundle. Correlate versions across boundaries and test for drift. |
| D4 | **warpy is its own token issuer** (RFC 8693 token exchange, ES256 JWTs with `act` chains). Keycloak (or Okta, Google, Entra) only authenticates humans. | The PRD requires the issuer to keep grant relationships for cascading revocation. Keycloak's delegation support is still preview (26.8) and doesn't track grant trees. |
| D5 | **The gateway adapter is a plugin for an existing Python MCP gateway** (IBM ContextForge, Apache-2.0). The enforcement logic lives in a gateway-agnostic library, `warpy-enforce`. | The PRD ships "one gateway enforcement adapter", not a gateway. Later adapters (Envoy `ext_authz`, agentgateway) call the same core over HTTP. **Fallback:** if Spike S3 fails, build a lean proxy on the official MCP Python SDK. |
| D6 | **Revocation path uses a durable Postgres commit, an ordered change stream, and a replica at each boundary that uses a lease.** Start with a 10 s lease candidate. The data boundary must recheck the presented grant and its ancestors for each new read. | The release gate is a measured maximum of 30 s for every managed boundary, including under partition. Warpy owns grant revocation and measures policy, rights, and purpose freshness independently of Ranger polling. |
| D7 | **Two Warpy components.** `warpy-control` owns the registry, purposes, grant issuer, mandates, evidence, and API. The Python `warpy-enforce` library runs at the tool gateway and in the reference data service. Use one Postgres instance for Warpy state. | The components can share a deployment while preserving their trust boundaries. The signing key moves to KMS or Vault Transit later. |
| D8 | **Workload identity in v1 is `private_key_jwt` per deployment**, behind a pluggable attestor interface. A Kubernetes service-account token attestor comes next, then SPIFFE. | Works in docker compose and Kubernetes with no extra infrastructure. |

**Division of labor (the core idea):**

- **Ranger** evaluates standing policy for the subject, deployment, and purpose, including data restrictions.
- **Warpy grants** bind a specific run and approved purpose to its delegated scope and lifetime.
- **The gateway and data service** each bind the exact operation to both kinds of authority and write the decision before acting.

---

## 3. Architecture

```
 Maya/Dev ─OIDC─► Claims app ─► Claims service (verifies case assignment; signs TASK ASSERTION:
                                  sub=maya, case=C-184, purpose=claim-review@v3, exp)
                       │
                       ▼
 ┌──── Agent runtime: LangGraph + warpy SDK ─────────────────────────────┐
 │ deployment key (private_key_jwt) · run IDs · delegate() → child runs  │
 │ main assistant ──► specialist ──► spawned reader      scheduler(mandate)│
 └───────┬─────────────────────────────────────────────────────────────────┘
         │ RFC 8693 exchange: subject=task assertion | mandate, actor=deployment
         ▼
 ┌──── warpy-control (FastAPI + Postgres) ───────────────────────────────┐
 │ Registry · Purpose catalog · Grant service + issuer (JWKS) · Mandates │
 │ Revocation (recursive cascade, outbox seq) · SSE change stream + acks │
 │ Evidence store (hash-chained) · Policy compiler ──REST──► Ranger Admin│
 └──────┬─────────────────────────────────────────▲──────────────────────┘
  stream + heartbeat (lease)             decision records · receipts · events
        ▼                                          │
 ┌──── MCP gateway: ContextForge + warpy-enforce plugin ─────────────────┐
 │ verify JWT → replica: grant chain/deployment/subject → canonical args │
 │ → scope check → standing policy → approval? → DURABLE TOOL DECISION │
 │ → exchange for operation-bound tool credential → dispatch           │
 └──────┬────────────────────────────────────────────────────────────────┘
        ▼
 Claims MCP server ── structured read + delegated credential ──► Claims data service
    verify parent call and exact grant → decide scoped read → DURABLE READ DECISION
        └─ operation-bound backend identity ─► private Trino + Ranger (candidate)
                                               grant-specific rows + purpose masks
                                               ─► Postgres claims DB
                                               ─► receipts linked by read operation ID
 Ranger Admin ─policies/userstore─► Ranger PDP server, Trino plugin
```

### Hot path for one tool call

Target: p95 ≤ 50 ms added per protected action. Benchmark the complete tool and data route, including exchanges and durable writes.

1. **Authenticate.** Verify the grant JWT (aud=gateway) against cached JWKS. Check `tenant`, `act.sub`, the deployment and the run.
2. **Check the replica.** The presented grant and every ancestor must be active and unexpired. Verify current deployment, version, subject or mandate, purpose, and applicable limits. If any required state lacks a current trusted verdict, deny.
3. **Canonicalize the arguments.** Use RFC 8785 JSON canonicalization with the connector manifest's argument schema. Extract `resource` and `recipient`, and hash the arguments.
4. **Check the full grant scope.** The tool, action, resource, argument restrictions, and recipient must fit the presented grant and its ancestors. Intersect those restrictions with the active purpose and its approved destinations.
5. **Ask Ranger.** One `authorizeMulti` call to the PDP (co-located) with two requests:
   - (a) subject request: user=maya, context = {purpose, version, deployment, recipient};
   - (b) deployment request: user=deployment principal.

   Both must allow. Keep the policy IDs and version for the record.
6. **Check approval obligations.** If the action is high-risk, an approval must exist that is bound to this exact operation hash and hasn't expired.
7. **Write the decision record durably.** Use a local SQLite WAL with `synchronous=FULL`. If the write fails, block the operation. An exporter ships records to the evidence store asynchronously, idempotently by record ID.
8. **Exchange and dispatch.** Exchange for a credential limited to the target service audience and this allowed operation. The issuer binds it to the tenant, subject, actor and run, grant ID, purpose version, operation ID, canonical request digest including the recipient, and expiry. Cap expiry at the shortest applicable authority lifetime. Dispatch the exact approved call with `Idempotency-Key = operation_id`.
9. **Record the outcome.** Record the dispatch status. If the tool needs data, the data service performs a new decision for each read. Link the read decision and target receipt to the tool call. Mark an unresolved outcome as `outcome_unknown` after a timeout.

### Revocation path

1. **Single transaction:** mark the grant and its descendants revoked (recursive CTE on `parent_id`) and append an outbox event with a `seq`. The commit is the *durable acceptance* time.
2. **Push:** NOTIFY and SSE send the event to every boundary.
3. **Apply and acknowledge.** Each boundary applies the event and sends `POST /boundaries/{id}/ack {seq, clock_offset}`. A replica can renew its lease only after applying all changes through a fresh authoritative checkpoint. Deny if the source cannot establish freshness before the lease expires.
4. **Cancel in-flight work.** Attempt cancellation for tracked data queries and send MCP `notifications/cancelled` for in-flight tool calls where supported. Record each cancellation outcome separately.
5. **Show progress:** `warpy acks <revocation>` shows which boundaries have acknowledged, with timestamps.

---

## 4. Tool policy and data-boundary enforcement

- **Custom service definition `agent-tools`** (shipped as JSON):
  - Resources: `tenant > server > tool`.
  - Access types: `invoke`, `delegate`.
  - Policy conditions read from the request context: `purposes`, `deployments`, `recipients`.
  - Principals are persons and deployments.
- **Standing policy.** Warpy syncs persons, deployment principals, and eligibility from trusted sources into Ranger. These identities describe policy eligibility. Grant scope is keyed by the exact presented grant.

### Before a protected read

1. **Verify the delegated request.** The data service validates its audience-bound credential and the parent tool operation. It derives a canonical read specification from the connector manifest and the approved tool arguments. The specification includes the dataset, allowed rows or case IDs, columns, and result destination. Compare it with the requested read before issuing backend authority.
2. **Decide under the presented grant.** Resolve the exact grant ID and check its tenant, subject, actor and run, purpose, scope, expiry, and ancestors. Check current rights, deployment and target policy, and required restrictions. Use only the grant in this credential, even when another grant for the same person and purpose remains active. Missing or stale authority produces a deny before the query.
3. **Bind the permitted read to the backend.** Write the decision durably, then submit the approved parameterized query using backend authority mapped to that grant and read operation. Enforce the row filters and column masks where the data is read. Bind query execution, pooled sessions, and result reuse to the same authority. The data service holds the backend credential and submits queries through the protected route.
4. **Report the outcome.** Link the backend query ID and receipt to the read decision and parent tool operation. Report confirmed rows only when the backend supplies that evidence.

### Trino and Ranger candidate

- Test a signed, operation-scoped Trino principal that maps one-to-one to an immutable binding of `tenant_id`, `grant_id`, and `read_operation_id`. If the authenticated identity reaches row-policy evaluation without collapsing or allowing impersonation, use that binding to select the exact row scope and check that the grant chain is still valid. Block access to governance tables and alternate catalogs or routes that could bypass the restriction. [Trino JWT authentication](https://trino.io/docs/current/security/jwt.html) · [Trino user mapping](https://trino.io/docs/current/security/user-mapping.html)
- Prove that the plugin can apply the required standing policy and masks to this identity. Claim review masks claimant contact fields. Quality sampling de-identifies cases and denies identifiable attachments. Prove that a standing policy update cannot silently remove required restrictions. [Trino Ranger access control](https://trino.io/docs/current/security/ranger-access-control.html)
- Publish and verify the activated policy bundle at each enforcing boundary. A backend dataset is eligible for protected reads only when its target can enforce the grant-specific scope and required masks. Block a read until the target acknowledges those restrictions.
- If the Trino candidate fails, evaluate a governed data adapter with backend-enforced row and column restrictions against the same tests. The Phase 0 decision must name a passing data enforcement path before Phase 3 can start. Gate coverage and release on that path.
- At cutover, disable the old shared credential, terminate or constrain its existing sessions, and close equivalent direct routes. `warpy cutover verify` must prove rejection on every enumerated route.

---

## 5. Data model (Postgres, `tenant_id` + RLS on every table)

- **`registry`:**
  - `agent_definition`, `agent_version` (digest), `deployment` (status, attestor keys), `run`
  - `ownership` (creator, owner, assigned users, initiator, subject and approver, each recorded independently)
  - `route`, `operation`, `coverage(route, op, capability, level, evidence)`
  - `sighting`, `identity_link` (reversible merges, preserved conflicts)
  - `discovery_source` (last_sync, scope, stale)
- **`authz`:**
  - `purpose` (id, version, meaning, permitted uses, trusted assertion issuers, approved resources and destinations)
  - `mandate` (sponsor, department, purpose, limits, review_date, trigger)
  - `grant` (subject, actor deployment and run, parent_id, path, scope JSON, purpose version, exp, status, limits)
  - `read_binding` (tenant, presented grant ID, read operation ID, parent tool operation ID, canonical read digest, backend identity, expiry)
  - `approval` (op_hash, approver, exp)
  - `outbox_event` (seq bigserial), `boundary_ack`
  - `policy_bundle` (version, author, approver, status)
- **`evidence`:**
  - `decision_record` (all PRD p5 fields, authority checkpoint, enforcement boundary, operation ID, optional parent operation ID, and `prev_hash`)
  - `receipt`, `cancellation`
  - `checkpoint` (signed Ed25519 chain head)
  - `access_log` (who read evidence)
  - Partitioned monthly so retention can be set per tenant.
  - The ingest role can only insert. Read access is restricted and logged.
- **`gov` for the Trino candidate.** Restricted views resolve one verified backend identity to its read binding and current grant chain. Expose only the exact permitted scope to policy evaluation.

**Formats published as versioned JSON Schemas in `docs/formats/`:** grant token claims, decision record, receipt, export bundle, and connector manifest.

---

## 6. Failure contracts (PRD p6 → mechanism)

| Condition | Mechanism |
|---|---|
| Queued or streaming work | Decide tool calls and reads at execution time, including after a resumed LangGraph checkpoint. Recheck streams at documented checkpoints and attempt cancellation where supported. Record the last permitted action, rejection time, and cancellation outcome separately. |
| Policy, grant or PDP unreachable | Deny when any required dependency cannot supply a current trusted verdict. A replica may supply that verdict within its configured lease. On reconnect, resume from `last_seq` and reject older snapshots. |
| Stale native policy | Restriction-dependent operations are blocked until the plugin activates the required bundle version. |
| Audit export lost | Records are buffered in the local SQLite WAL. If the local durable write fails, covered operations stop. Late receipts are reconciled by operation ID. |
| Retry or concurrency | The operation ID doubles as the idempotency key. An uncertain outcome is reconciled through a receipt lookup before retrying. |
| Rights change, offboarding, or purpose retirement | Check subject rights and the grant's purpose version at the gateway and data boundary. Revoke personal grants on offboarding, suspend a mandate when it loses its sponsor, and invalidate grants bound to retired purposes. In Phase 0, specify how each source establishes freshness and what change events invalidate cached state. |
| Administrative safety | Policy author, release approver and incident responder are separate roles. `apply` requires a different approver from the author. Rollback restores policy bundles but never grants, because revocations are tombstones. |

---

## 7. How this makes adoption *fast* (the startup angle)

- **`warpy up`** starts the full reference stack, including the data enforcement path selected in Phase 0, with the Maya/Dev/scheduler scenario seeded. **`warpy test acceptance`** runs the PRD suite locally.
- **Starter templates** in `governance.yaml` cover common purposes, tools and masks. `plan` shows a readable diff before anything changes in Ranger.
- **Observe mode on day 1:** the gateway records *proposed verdicts* without blocking. `warpy observe report` lists would-be denials and mismatches, and suggests least-privilege policy from real traffic. This automates PRD migration stage 2.
- **Route mapper.** `warpy routes map` inventories credentials, gateway and direct paths, queues, jobs and environments, and marks each route enforced, observable or unknown.
- **One-flag canary** per cohort. **`warpy cutover verify`** runs the probes automatically. **`warpy preview revoke|suspend`** shows the blast radius before acting.
- **Existing data stays where it is.** The reference data integration enforces approved reads over the existing claims database.
- **Three-line SDK wrap** for a LangGraph app.
- **Lighter `--profile tools-only`** for evaluation. The full pilot requires the tool and the data path.

---

## 8. Repo layout (uv workspace, Python 3.13 — the `apache-ranger` 0.0.13 client requires 3.13+)

```
warpy/
  packages/
    warpy-core/        # domain types, grant algebra (narrowing, limits), RFC 8785 canonicalization,
                       # JWT/JWKS utils, record schemas (Pydantic v2)
    warpy-control/     # FastAPI: registry, purposes, grants/issuer (/oauth/token), mandates,
                       # revocation+outbox, SSE stream, acks, SCIM, evidence ingest, operator API
    warpy-enforce/     # decide() pipeline for both boundaries, replica+lease client, log + exporter,
                       # PolicyEngine interface (RangerPdpEngine; CedarEngine for bake-off only)
    warpy-contextforge/# ContextForge plugin: tool_pre_invoke → decide(); post_invoke → receipt
    warpy-ranger/      # service-def JSON, governance.yaml compiler, Ranger admin sync, drift
                       # checker and plugin-ack poller
    warpy-sdk/         # GovernedRun, delegate(), MCP client token injection, cache/memory
                       # namespacing, run events; warpy_sdk.langgraph adapter
    warpy-cli/         # Typer: up, plan/apply/approve, routes, observe, canary, cutover,
                       # grant ls/tree, preview, revoke, suspend, acks, trace, export, test, bench
  examples/claims/     # governance.yaml, claims MCP server, data service and backend adapter,
                       # task assertions, seed data, assistant, specialist and nightly report job
  deploy/compose/      # docker-compose.yml + profiles (full, tools-only), Ranger/Trino configs
  acceptance/          # pytest scenarios for PRD p8, fault injection (docker pause/network
                       # disconnect via docker SDK), locust latency + revocation probes
  conformance/         # connector conformance tests (5 capabilities) → published per connector
  docs/                # formats/, ADRs, THREAT_MODEL.md, SECURITY.md, compatibility rules
```

**Libraries:** FastAPI, Pydantic v2, SQLAlchemy 2 + Alembic, psycopg 3, PyJWT[crypto] or joserfc, httpx, sse-starlette, Typer, `apache-ranger` (admin + PDP clients), `mcp`, `langgraph` + `langchain-mcp-adapters`, `rfc8785`, OpenTelemetry SDK (span links for queued work), pytest + hypothesis, Locust. **No Go anywhere.**

---

## 9. Build phases (solo maintainer, rough weeks)

**Phase 0 — Spikes and ADRs (weeks 1–2).** These settle PRD p9's open decisions before any product code is written.

- **S1:** run Ranger 2.9 Admin + PDP in compose. Register `agent-tools`. Call `authorizeMulti` with context conditions from Python and measure p95.
- **S2:** Prove the data boundary contract on Trino + Ranger, then use the same fixtures for a fallback if necessary.
  - Carry the signed, read-specific identity through JWT validation, user mapping, and policy evaluation. Confirm the effective identity cannot be selected by a request header or inherited from a pooled session.
  - Use two simultaneous same-person, same-purpose grants for disjoint cases. Demonstrate row and field enforcement at the backend, including a narrower child grant. Revoke one grant while the other stays live and repeat the probe with its original still-unexpired credential.
  - Change the target resource, fields, or destination after the tool decision and demonstrate that the read is denied. Verify alternate and direct paths reject the retired shared credential.
  - Verify policy-version activation, fail-closed behavior on stale state or unavailable checks, and linked pre-execution decisions and query receipts. Exercise cancellation separately from the decision to reject new work.
- **S3:** ContextForge plugin. Can it block before dispatch, inject a per-call downstream header, observe the result, and how much latency does it add? If not → lean MCP-SDK proxy.
- **S4:** engine bake-off on the shared fixtures: shared deployment, narrower child, explicit deny, changed arguments, missing context. Compare Ranger PDP with cedarpy on correctness, explanation, latency and operator burden.
- **ADRs:**
  - 001 tool engine
  - 002 grant-store consistency + lease
  - 003 purpose vouching + run binding
  - 004 gateway
  - 005 evidence integrity
  - 006 grant-bound data enforcement and backend identity
- **Exit:** select a data path that passes the S2 authorization fixtures. Assign a source, invalidation rule, and freshness bound to each required input at each boundary, including current rights, grant status, purpose version, and activated policy. Resolve remaining assumptions through measurable gates.

**Phase 1 — Core + grant service (weeks 3–5).**

- Grant algebra with property tests: child ⊆ parent, child exp ≤ parent exp, limits, no pooling, tenant isolation.
- Token exchange for verified task assertions and mandates. Issue audience- and operation-bound credentials from allowed decisions and verify that each exchange preserves or narrows authority.
- Recursive revocation with the outbox, the SSE stream and acks.
- SCIM deprovisioning.

**Phase 2 — Enforcement + gateway (weeks 5–7).**

- `decide()` pipeline: replica + lease, canonicalization, scope check, Ranger PDP, approvals, durable log + exporter, observe mode.
- ContextForge plugin.
- Evidence store with hash chain and signed checkpoints.

**Phase 3 — Data integration (weeks 7–9).**

- Implement the data service's per-read decision and the grant-bound backend authority selected in Phase 0.
- Compile `governance.yaml` for both boundaries, with plan/apply/approve, drift detection, and acknowledgment of activated policy.
- Enforce row and column restrictions at the backend, restrict direct access, and link backend receipts and cancellation to read operation IDs.

**Phase 4 — Runtime SDK + reference case (weeks 9–10).**

- `GovernedRun`, `delegate()` (child run + audience-bound child grant), and namespacing of LangGraph checkpointer, memory and cache by grant.
- Nightly report job on a department mandate.
- The full Maya/Dev/scheduler scenario running end to end.

**Phase 5 — Registry, discovery, operator CLI/API (weeks 10–12).**

- Discovery sources: runtime events, gateway sightings, and a read-only ContextForge registry plus a Docker/Kubernetes label scan, all reconciled with staleness tracking.
- Identity linking and coverage.
- CLI commands: preview, revoke, suspend, acks, trace, export.

**Phase 6 — Acceptance, resilience, release candidate (weeks 12–14).**

- PRD p8 suite, fault injection, published latency and revocation benchmarks.
- Docs, threat model, conformance results.
- Apache-2.0 license after reviewing dependency licenses.

**Phase 7 — Migration toolkit and pilot release gate (weeks 14–16).**

- Route mapper, observe report, canary, cutover verify.
- Rollback that never restores revoked grants and marks degraded routes.
- Pilot runbook covering all 5 PRD stages.
- Validate the release criterion with an independent team's named route, verified credential retirement, selective revocation, and evidence reconstruction. Record production adoption separately from a successful reference run.

---

## 10. Verification

- **Unit and property tests** (`pytest`, `hypothesis`) cover grant narrowing, cascading revocation, lease expiry, canonicalization stability, and rejection of older replica snapshots. Out-of-scope seed requests must produce zero allows.
- **End-to-end** (`warpy up && warpy test acceptance`), covering PRD p8:
  - **Per-grant data isolation is a release gate.** Give Maya two live claim-review grants on the same deployment, one for C-184 and one for C-185. Each backend credential must read only its case. Test that a narrowed child cannot read the cases or fields excluded by its own grant. Withdraw C-184 and retry at the data boundary with its original, unexpired credential. Verify that the C-184 grant and its descendants are denied because of revocation within 30 seconds of the durable commit. The C-185 grant, Dev's grant, and the scheduled mandate must keep working.
  - **Execution-time enforcement.** Deny fresh and queued work for revoked authority. Test expired leases, rights changes, and purpose retirement. Probe both the gateway and the protected data path under load and loss of fresh state.
  - **Exact operation and purpose.** Claim review and quality sampling return different masked outputs for the same person. Deny a self-asserted purpose, a wrong case, a changed argument or recipient, a disallowed export, a cross-tenant request, and broader child scope. Prove that an allowed tool can still produce a denied read. The retired shared credential must fail on every enumerated route.
  - **Evidence and resilience:**
    - An idle deployment and a short-lived child are discovered.
    - An ambiguous caller is recorded as a sighting, and a stale source is flagged.
    - `warpy trace <op>` reconstructs a linked tool and read decision, including an allow, a deny, and a missing receipt. Verify durable pre-execution decision coverage on all enumerated protected paths.
    - The PDP, the grant service and audit are each disconnected in turn, and each produces the p6 outcome.
- **Benchmarks** (Locust, same route with enforcement on and off):
  - **Latency.** Measure p95 added authorization time against the 50 ms gate across serial checks, exchange, and durable writes. Publish p50/p95/p99 cold and warm, hop count, concurrency, issuance rate, and end-to-end workflow overhead.
  - **Revocation.** Probe every boundary under load and partition, record clock uncertainty, and report the worst time from the durable commit to rejection of new affected actions. The gate is 30 seconds. Report in-flight outcomes separately.

---

## 11. Honest limits and risks

- **Ranger is heavy.** The full stack needs about 6–8 GB of RAM: Ranger Admin, PDP, Trino and Postgres. Solr or OpenSearch isn't needed, because Ranger audit goes to log files and warpy keeps the evidence. The `tools-only` profile mitigates this.
- **The Ranger PDP is new in 2.9.** Pin the version and keep it behind `PolicyEngine`. Its wire format may change.
- **Ranger polls for policy and userstore updates.** Measure policy activation and eligibility freshness at each boundary. Warpy controls its grant revocation stream and tests the combined path.
- **Operation-scoped identity at Trino is unverified.** S2 must prove that the backend evaluates the exact presented grant alongside standing policy and masks. The Python implementation constraint applies to any fallback.
- **Isolating LangGraph subagents depends on the SDK.** Where a framework can't isolate them, actions are attributed to the host deployment, as the PRD allows.
- **Not addressed in v1:** prompt injection, content inspection, and actions that already committed externally. These remain the application owner's responsibility, as the PRD states.
