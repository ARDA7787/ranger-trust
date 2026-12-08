# Warpy behavior controls implementation plan

Use this file to run one phase per session. The phase owner is the lead. Each ticket below is a work order for one area agent. The starting repository revision was `63fcd50` on `dev`. At execution time, fetch the current `origin/dev` and reconcile any intervening changes. Phase 0 froze the normative contract in `docs/CONTRACTS.md` (§8 and §9 [`§9.1`–`§9.10`]) and completed the SDK/reference characterization baseline.

## Start a session

Paste this prompt, replace **N**, and give the lead the path to this file. After Phase 0 use `docs/BEHAVIOR_IMPLEMENTATION_PLAN.md` from the repository.

> Run Phase **N** of the Warpy behavior controls plan. Act as lead. Read the plan, AGENTS.md, WARPY_PLAN.md, docs/CONTRACTS.md and the relevant shared core modules. Check the preceding exit gate against merged GitHub PRs and current dev. Resume existing work if this phase was interrupted. Spawn one implementation agent per listed area with its ticket and the common worker instructions below. Give each writer an isolated worktree. If slots are limited, queue the remaining tickets. Keep the lead available for integration. Follow the GitHub review loop, run the exit checks and report PR URLs, tested SHAs, check results and outstanding work. Stop at this phase’s exit gate.

| Phase | Runs after | Concurrent work | Exit evidence |
|---|---|---|---|
| 0. Contract and fixtures | Current dev | Lead decisions, CLI runbook, reference characterization | Published plan, agreed example verdicts and frozen interfaces |
| 1. Shared primitives | 0 | Lead core, Ranger generated schemas, enforce storage tests, control service tests | Compatible models and schemas on dev, passing contract vectors |
| 2. Declared limits | 1 | Control service, enforce guard, Ranger compiler/PDP, CLI inspection | Tested producers and consumers, reviewed policy diffs |
| 3. Integrated enforcement | 2 | Reference/SDK wiring, enforce failure tests, control lifecycle tests, CLI operations | Real calls and reads, containment and recovery proven |
| 4. Learned baselines | 3 | Lead statistics, CLI learner, enforce runtime flags, reference acceptance | Approved baselines produce alerts on live traffic |
| 5. Qualification and release | 4 | CLI benchmarks, reference live acceptance, enforce restart/partition, lead integration | Measured gates and a release PR for the owner |

The deterministic controls can ship after Phase 3 if their Phase 5 qualification checks pass. Learning adds no dependency to that release. Each phase below identifies work that can start with fixtures and work that must wait for a producer.

For a three-worker pool, start control, enforce and Ranger first in Phase 2. Start CLI as soon as one slot frees up. In Phase 3 start reference, enforce and control first. In Phase 4 the lead supplies the model signatures and golden JSON first; CLI, enforce and reference can then use the same fixture independently. Each consumer replaces its mock with at least one test against the actual producer before the phase closes.

| Area and branch | Start reading here | Local test command from that worktree |
|---|---|---|
| lead · `agent/lead` | `core/bundle.py`, `core/evidence.py`, `core/state.py` under `src/warpy/` | `uv run --locked pytest tests/core` |
| control · `agent/control` | `control/grants.py`, `store.py`, `revocation.py`, `routes_evidence.py` | `uv run --locked pytest tests/control` |
| enforce · `agent/enforce` | `enforce/decide.py`, `data.py`, `gateway.py`, `evidence_log.py`, `replica.py` | `uv run --locked pytest tests/enforce` |
| Ranger · `agent/ranger` | `ranger/governance.py`, `compiler.py`, `pdp.py`, `docs/formats/generate.py` | `uv run --locked pytest tests/ranger -m 'not docker'` |
| CLI · `agent/cli` | `cli/main.py`, `policy_commands.py`, `evidence_commands.py`, `migration_commands.py` | `uv run --locked pytest tests/cli` |
| reference/SDK · `agent/reference` | `stack.py`, `reference/claims/data_service.py`, `publish.py`, `sdk/client.py`, `sdk/langgraph.py` | `uv run --locked pytest tests/sdk tests/reference -m 'not docker and not acceptance'` |

## GitHub instructions for every worker

> Your assigned ticket is your scope. Read AGENTS.md and the phase contract before coding. Work only in the paths owned by your area. Include the regression tests with each logical change. Commit and push after each working slice. Open one PR for your area in this phase as soon as the first commit is pushed. Push subsequent commits and review fixes to that PR. Report cross-area needs with failing inputs, expected output and the owning area. Return the PR URL, head SHA, test command/result, and anything still pending.

1. The lead inventories `git worktree list`, existing area branches, and open PRs into `dev`. Use one active writer per area. Resume your own branch if the phase is in progress. If another task owns it, queue the ticket. Keep the shared checkout and its staged files intact.
2. For a new area branch, fetch `origin`, then run the following from the repository root with your own area and worktree path. The example is for control.

   ```sh
   git fetch origin
   git worktree add -b agent/control ../warpy-behavior-control origin/dev
   cd ../warpy-behavior-control
   uv sync --locked
   ```

3. Stage specific owned files. Use `git commit -m "control: persist authenticated anomaly reports" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"` with your actual area and summary. After **every** commit run `git push -u origin agent/control` with your branch. Open a draft immediately, for example `gh pr create --draft --base dev --head agent/control --title "control: persist and act on behavior anomalies" --body-file /path/to/pr-body.md`. Write the body file outside tracked source.
4. The PR body names the phase and ticket, contract clauses, dependencies, observable behavior, tests run, and any unresolved issue. Include one allow/deny example for enforcement changes. Mark it ready once its tests pass. If the review bot runs only on ready PRs, request its review then. Inspect review threads and checks after each push. Fix reproducible findings in a new commit, include the test, push, and reply with the SHA. Explain disagreements with code or contract evidence. Escalate unresolved policy choices to the lead.
5. Only the lead merges into `dev`. Merge the reviewed head with a merge commit after applicable CI passes and actionable feedback is resolved. Refresh lagging branches using `git fetch origin` and `git merge origin/dev`. Preserve every published commit. After merge, verify the tip is reachable from `dev`, required CI passed, and the worktree is clean before retiring the area branch. Start the next phase on a fresh area branch from updated `dev`. The owner merges the release into `main`.
6. Use the real CI gates. Agent pushes run the unit/schema workflow. PRs targeting `dev` run unit/schema plus the reference demo and acceptance workflows. The lead checks the latest combined commit and integration CI. If GitHub, CI or the review bot is unavailable, record its status separately from local test results. The bot reviews code and the lead owns the merge decision.

## Contract decisions for Phase 0

All contract items below were frozen in Phase 0 (`docs/CONTRACTS.md` §8 and §9 [`§9.1`–`§9.10`]).

### What consumes a budget

| Rule and frozen default | Accounting key and event |
|---|---|
| 30 tool calls per sliding minute | Tenant + run + gateway instance. Count each durably admitted tool call once. |
| 500 calls and 25 distinct resources per workflow | Tenant + root grant ID + gateway instance. All descendant calls contribute. Use the canonical non-null resource on admitted gateway calls. Repeated reads of an already counted resource cannot consume another distinct slot. |
| 5 calls per rolling hour for configured high-risk tool | Tenant + run + gateway instance + full tool name. Example override for `claims/send_summary`. Count admitted calls. |
| 3 reads per operation | Tenant + issuing gateway + parent tool operation + data-boundary instance. Count admitted reads. One tool call followed by two reads consumes one gateway call and two read slots. |
| 5 qualifying denials per sliding minute | Tenant + run + boundary instance. Count each final, authenticated, attributable denial once. The fifth triggers local containment. |
| 20 delegated children per workflow | Tenant + root grant ID, counted at control over all successfully issued child grants, including expired or revoked children. The existing active-child and active-tree caps still apply. |
| 100 calls per mandate day when configured | Tenant + mandate + gateway instance, across all its runs. UTC calendar day. Count admitted tool calls. |
| Mandate/purpose active hours when configured | Check exchange (mandate), tool admission, and data admission. UTC half-open window `[start, end)` (`0..23` `StrictInt`, `start != end`). `[2,4]` permits 02:00 through 03:59:59…; `[22,2]` wraps midnight; multiple applicable windows intersect. Reject equal endpoints. |
| 3 contained runs per mandate in rolling 24 hours | Count distinct runs at control, once per `run_id`, by durable containment `committed_at` (`(committed_at - 86400.0, committed_at]`). On the third, suspend the mandate and revoke its grants in the same transaction through the existing service. |

Define rolling windows as `(now - duration, now]` (`docs/CONTRACTS.md §9.3`, `§9.10` Vector 1). Evaluate the candidate, permit equality for usage budgets, deny the first excess. With an otherwise healthy run, 30 admitted calls and 5 subsequent attempts in the same minute produce allows 1–30, ordinary `behavior_limit` on 31–34, and `behavior_limit` with durable containment on 35. A retry is a new attempt for denial tracking. Repeated pre-dispatch/pre-read checks (`check_before_dispatch`, `check_before_read`), replay of a sealed evidence row, retry of an anomaly report, or `mode="observe"` evaluations add zero enforced usage slots and zero enforced strikes. A caller-supplied operation ID (`_meta["warpy/operation_id"]`) alone cannot make new admissions free. Budget reservations survive an uncertain downstream outcome (`failed` or `outcome_unknown`).

Configured sections (`docs/CONTRACTS.md §9.2`) are `behavior.defaults`, `purposes`, `tools`, `mandates`, `deviation` and `baselines`. `PolicyBundle.behavior: BehaviorConfig | None = None` preserves legacy SHA-256 `content_digest()` when `None` (`§9.1`), while `effective_behavior()` applies built-in defaults on upgraded installations even with an old bundle. Allow sparse purpose/tool/mandate settings (`extra="forbid"`). **Frozen override rule (`§9.2`):** `behavior.purposes` replaces shared `behavior.defaults`, while simultaneously applicable `behavior.mandates` and `behavior.tools` caps on one metric tighten via `min`; applicable `active_hours_utc` windows intersect. A learned threshold can only tighten an existing declared cap (`min(declared_cap, max(reviewed_floor, deny_ratio * p99))`). Require positive `StrictInt` counts (rejecting booleans), valid cross-references, valid `deny_floors` keys, finite ratios `deny_ratio > flag_ratio >= 1.0`, and deterministic dotted-path `GovernanceError` messages. Use a targeted fixture or test clock for the nightly schedule so ordinary acceptance can run at any hour; note from `0R` (`tests/reference/test_seed.py`) that `C-201` is already seeded in `seed.py` (`claims.db` and `acme.claims`, unassigned), whereas shipped `governance.yaml` `mdt-nightly-quality` covers only `C-184`, `C-185`, and `C-200`, so Phases 3/5 use a test-specific 4-case mandate bundle without modifying shipped `governance.yaml` cases.

Use this candidate YAML as the shared compiler/CLI fixture. Production governance follows the existing author and approver flow.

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

### Denial and suspension

- Keep the existing first-failure order (`docs/CONTRACTS.md §5`, `§6`, `§9.4`). Check `guard_unavailable` (`4a`) and `local_containment` (`4b`, marking a locally contained ancestor's chain unusable on that same boundary) immediately after `policy_unavailable` (`4`), and evaluate behavior limits, `active_hours_utc`, and learned baseline deviations before Ranger (gateway step `8a`, data step `7a`), followed by serialized final admission and durable commit (gateway step `11`, data step `9`). Recheck freshness, chain/credential expiry, local containment, `active_hours_utc`, and high-risk approval (`check_before_dispatch` / `check_before_read`) immediately before dispatch/read with zero additional charges. Earlier final denials still pass through attribution and escalation, preserving their primary `reason` on the triggering attempt with a structured `ContainmentInfo` annotation. Later attempts on the locally contained run return `behavior_limit` (`rule="local_containment"`) while its chain appears active; after suspension replicates, step `3` (`chain_problems`) returns `grant_inactive`.
- Qualifying authenticated reasons (`is_qualifying_denial`, `docs/CONTRACTS.md §9.4`) include `bad_arguments`, `unknown_tool`, `out_of_scope`, `purpose_mismatch`, explicit subject/deployment policy rejection (`policy_origin in {"policy_denied", "deployment_denied"}`), `read_mismatch`, `dataset_denied` and `behavior_limit` from budget exhaustion or `learned_deny`. For high-risk operations, exempt the first `approval_required` for the same `(tenant, run_id, op_hash)` in `(now - 60.0, now]` (0 strikes) and count subsequent pending attempts (1 strike). Exclude expected `active_hours_utc` schedule closure (`rule="active_hours_utc"`, 0 strikes) and `local_containment` (`rule="local_containment"`, 0 strikes, 0 duplicate containment reports) from the probing count.
- Carry typed `PolicyOrigin` (`"allowed"`, `"policy_denied"`, `"deployment_denied"`, `"pdp_timeout"`, `"pdp_unreachable"`, `"pdp_invalid_reply"`, `"pdp_stale_revision"`, `"missing_identity"`) on `AccessResult.origin`, `DecisionRecord.policy_origin`, and optional error `data["policy_origin"]` (`docs/CONTRACTS.md §9.4`–`§9.5`). Timeouts, invalid replies, unknown/stale revisions, missing identity, failed evidence (`evidence_unavailable`), guard unreadiness (`guard_unavailable`), stale leases (`stale_authority`) and unverifiable credentials (`invalid_token`/`invalid_credential`) fail closed and add zero agent strikes while preserving existing public deny codes (`policy_denied` / `deployment_denied`).
- Exchange violations return OAuth `invalid_grant`; preserve existing `invalid_scope` semantics for bad requested narrowing and `unauthorized_client` for actor/deployment or policy-forbidden delegation (`docs/CONTRACTS.md §3`, `§3b`, `§3c`, `§9.4`). A verified active mandate attempting to start outside `active_hours_utc` returns `invalid_grant` with zero new runs/grants and zero strikes. Repeated rejected child exchanges (`3c`) use the authenticated parent's `run_id` as the attribution key and qualify on `cross-tenant`, `invalid_scope`, delegation caps (including cumulative `children_per_workflow`), and explicit Ranger delegation refusal (`policy_origin in {"policy_denied", "deployment_denied"}`). Denied issuance commits strike counters, internal control exchange anomalies (`boundary_id="control"`), run suspension, and mandate escalation inside `Store.write()` *before* returning OAuth `400` (never rolling back on `ExchangeError`) and creates zero grants.
- On containment the boundary atomically seals the `DecisionRecord`, records `local_blocks` and queues `anomaly_outbox` in its shared SQLite evidence database (`WAL`, `synchronous=FULL`, zero remote calls under lock; `docs/CONTRACTS.md §9.6`). A background worker sends the same `anomaly_id` and payload until control returns HTTP `200` (quarantining terminal `403`/`409` without clearing `local_blocks`). Retain `local_blocks` until the replica reflects `run.status == "suspended"` or an authoritative terminal run/grant state. A lost acknowledgment, crash, or restart preserves the block; rolling windows query event timestamps rather than insertion order. Control durably suspends the run and uses the current authority stream. The `<= 30 s` gate starts at control's durable `committed_at`, with `committed_at - detected_at` measured separately (`§9.7`). During an isolated reporter outage, the originating boundary continues blocking locally.
- Count limits have the per-instance scope in the table (`boundary_id` is part of the accounting key; `docs/CONTRACTS.md §9.6`). Two gateway replicas each with a 30/minute budget can collectively admit 60. State this in operator docs and release evidence. A global atomic cap requires another design. The existing suspend-run mechanism protects new operations, including children via their grant chains. Recovery for a run uses a new run. Mandate resume uses the existing responder-authorized endpoint, with sponsor coordination in the operator guide.

### Stable interfaces to publish

- Lead defines pure policy, activity, breach, baseline, deviation and anomaly models in `src/warpy/core/` (`docs/CONTRACTS.md §7`, `§9.1`, `§9.5`, `§9.8`): `ids.ANOMALY = "anm"`, `PolicyOrigin` / `AccessResult.origin` / `PolicyBundle.behavior` in `warpy.core.bundle`, `DecisionRecord.policy_origin` / `DecisionRecord.behavior` in `warpy.core.evidence`, the governed settings in `warpy.core.behavior_config`, `warpy.core.behavior` (`effective_behavior`, `is_within_active_hours`, `evaluate_candidate`, `is_qualifying_denial`, `learned_deny_threshold`) in Phase 1, and `warpy.core.baseline` (`FEATURE_VERSION = "v1"`, `WorkflowFeatures`, `workflow_features`, `learn`, `deviations`) in Phase 4. Historical compatibility (`§9.1`): `behavior` and `policy_origin` are left out of dumps while unset, so `content_digest()`, `record_hash()` and `_matches_record_hash()` stay unchanged and pre-behavior readers still parse bundles without a behavior section. Wire JSON fixtures live in `§9.5`, and 6 normative test vectors live in `§9.10`.
- `POST /v1/anomalies` (`docs/CONTRACTS.md §4`, `§9.7`) uses `BoundaryAssertion` authentication, binds `report.boundary_id == caller_boundary_id` and validates tenant/grant/run/workflow relationships in `Store.write()` (`403` on forgery), and derives `mandate_id` from `grant.mandate_id`. It returns `200` with `duplicate: bool` for new or identical retried payloads, and `409` for a reused `anomaly_id` with a changed payload. Control persists internal exchange anomalies with `boundary_id="control"`. `GET /v1/anomalies?tenant=…&run_id=…&mandate_id=…&action=…&limit=…` uses `op:viewer` access, required `tenant` filtering, and deterministic `(committed_at, anomaly_id)` ordering.
- Standardize flag-only evaluation (`BehaviorFlag`, `docs/CONTRACTS.md §9.8`) for learned features on the normal dispatch path; opt-in `learned_deny` requires explicit `deny_floors[feature] > 0`, eligible support/p99, matching `declared_cap`, and held-out replay. Global gateway `mode="observe"` isolates simulated evaluation (`enforced=False`, `coverage="observable"`, `simulated_deny` on `DecisionRecord.behavior`) and never suspends runs, mutates enforced counters/blocks, posts `POST /v1/anomalies`, or contributes to production learning (`§9.4`). Frozen reason codes in `docs/CONTRACTS.md §8` add `behavior_limit` and `guard_unavailable` (zero strikes at step `4a`), preserving all 16 existing reason codes (`invalid_token`, `stale_authority`, etc.). Note from `0R` (`tests/sdk/test_langgraph.py`): `langgraph` `default_retry_on(ToolDenied(...))` returns `True` (`ToolDenied -> ToolError -> Exception`), so Phase `3R` must explicitly prevent automatic retry loops on `ToolDenied` when `RetryPolicy` is configured.
- Record the approved scope change in `docs/CONTRACTS.md §9.1` and `docs/THREAT_MODEL.md §4` (`0C`, with full behavior-control threat rows added in `3K`). `WARPY_PLAN.md` is outside enumerated area ownership in `AGENTS.md` §3, so `§9.1` records the exact owner request for `WARPY_PLAN.md`. The CLI agent owns `docs/THREAT_MODEL.md`; the lead owns reference `governance.yaml` (`3L`).

## Phase 0 · Agree on the contract and publish the runbook

| Ticket | Work order | Done when |
|---|---|---|
| 0L · lead | Edit `docs/CONTRACTS.md` with the decisions above. Freeze defaults, reason precedence, action payloads, override resolution, actor attribution, historical evidence/bundle compatibility, startup failure and rollout order. Give every phase a linkable contract section. | Publish exact inputs/expected outputs for 30/31/35, a legitimate policy denial vs outage, two concurrent final-slot requests, data charges, and a duplicate report. |
| 0C · CLI | Copy this plan into `docs/BEHAVIOR_IMPLEMENTATION_PLAN.md` on `agent/cli`. Include the canonical path in the PR. Coordinate changes to the runbook with the lead's accepted contract decisions. | Future GitHub agents can read the runbook by checking out dev. |
| 0R · reference | Characterize existing public SDK denial propagation, LangGraph retry behavior, and the three-case nightly seed. Inventory fixtures for deterministic clocks, permitted additional cases, and a directly reusable data credential. Add a focused characterization test only where current coverage is missing. | Give the lead exact test paths and a minimal live fixture recipe. Existing behavior still passes. |

**Exit.** Merge the contract and runbook PRs, reconcile any changes in example numbers, and identify the exact dev SHA to hand to Phase 1.

### Reconciled Phase 0 baseline

- **`0L · lead` (`agent/lead`, `0000d81`)**: Froze `docs/CONTRACTS.md` §8 (`behavior_limit`, `guard_unavailable`), §9 (`§9.1`–`§9.10` including the 6 normative test vectors in `§9.10`), and aligned §3b, §3c, §4, §5, §6, and §7. Review corrected Vector 6 (three flags from call 7), the core module layout (no import cycle), wire compatibility of unset fields, and published rule and flag order.
- **`0C · CLI` (`agent/cli`)**: Published this canonical runbook (`docs/BEHAVIOR_IMPLEMENTATION_PLAN.md`) and recorded the approved scope expansion in `docs/THREAT_MODEL.md` §4 (full threat-table expansion deferred to `3K`).
- **`0R · reference` (`agent/reference`, `32f914f`)**: Characterized SDK `ToolDenied`/`ToolError` propagation (`tests/sdk/test_client.py`), verified that `langgraph` `default_retry_on(ToolDenied(...))` returns `True` (`tests/sdk/test_langgraph.py`, requiring explicit non-retry filtering in `3R`), confirmed `C-201` is already seeded in `seed.py` (`claims.db` and `acme.claims`, unassigned) while `governance.yaml` `mdt-nightly-quality` covers only `C-184`, `C-185`, `C-200` (`tests/reference/test_seed.py`, `tests/reference/test_agents.py` — Phases 3/5 use a test-specific 4-case mandate bundle without modifying shipped `governance.yaml` cases), and characterized reusable `operation_id` credential checks across run suspension (`tests/reference/test_data_service.py`).

### Test fixture recipe (from `0R`, for Phases 1–5)

- **Clocks**: the modules `import time` as a module, so tests can patch `time.time` per module. Two clocks are not covered by that: PyJWT checks `iat`/`exp` against `datetime.now(timezone.utc)`, and `Replica.is_fresh()` uses `time.monotonic()`. Pure evaluators in `core` take `now` as an argument.
- **Fourth authorized case**: `C-201` is already seeded. Compile a test-only copy of `governance.yaml` with a four-case mandate; leave the shipped `mdt-nightly-quality` alone.
- **Reusable data credential**: `POST /v1/read` has no `jti` replay table, so one unexpired `OperationClaims` token (60 s) can be replayed before and after containment.

## Phase 1 · Create reusable types, compatibility fixtures and schemas

| Ticket | Work order | Required proof |
|---|---|---|
| 1L · lead | Implement `core/behavior_config.py` and `core/behavior.py` (policy/limits, effective settings, decisions and anomaly wire types) and `ids.ANOMALY`; extend `PolicyBundle`, `AccessResult` and `DecisionRecord` using the `docs/CONTRACTS.md §9.1` encoding. Raise `pyproject.toml` to `pydantic>=2.12` and refresh `uv.lock`. Add pure usage utilities and fake-clock tests in `tests/core/`. | Legacy stored bundles, snapshots and exports round-trip. Preserve existing digest for an absent behavior section; an explicit policy change changes the digest. Verify historical records with and without the old `detail` field and reject altered records. Test boundary instants, inheritance and tenant keys. |
| 1R · Ranger | Run `uv run --locked python docs/formats/generate.py` against the lead's candidate revision. Own resulting changes under `docs/formats/`. | `uv run --locked pytest tests/core tests/ranger/test_formats.py` passes on the combined tree. |
| 1E · enforce | Characterize evidence-store append, chain-head and reopen behavior on real SQLite files in `tests/enforce/`. Prepare fixtures for restarting the same boundary DB and two competing admissions. | Current suites green; fixtures can distinguish a stored decision, a dispatch and a failed durable write. |
| 1C · control | Characterize existing suspension, ancestor-chain invalidation, mandate resume, and serialized grant creation. Reuse current tests when coverage exists. Prepare authenticated boundary/tenant and deterministic clock fixtures. | Test fixtures can issue a root/child pair and a control case for another tenant without a running Docker stack. |

**Coordinating model and schema PRs.** The schema freshness test compares tracked JSON with the actual models. Open the lead PR against dev first. The Ranger agent generates schemas in a scratch worktree at the lead's pushed SHA, copies only the owned schema outputs to its area branch, and opens its schema PR **against `agent/lead`**. The lead reviews and merges that PR into its feature branch, reruns unit/schema and live PR checks, then merges the combined lead PR into dev. Refresh the schema patch if the core model changes. This exception keeps both owners' Git history and avoids a broken intermediate dev. Reuse it for a later phase that changes a tracked wire schema.

**Exit.** Shared types, compatible serialization and generated schemas are in the same tested dev revision. Area tickets may develop against agreed fixtures while that PR is in review.

## Phase 2 · Implement declared limits and reporting in parallel

| Ticket | Suggested commit sequence | Required proof |
|---|---|---|
| 2C · control | (1) Add durable anomaly storage and viewer route. (2) Implement authenticated idempotent reporting and transactional run/mandate actions using `Store.write` and existing revocation functions. (3) Add schedule and cumulative delegation rules in grant exchange. | Same report retried produces one effect, two boundaries containing one run count as one mandate strike, forged relationships rejected, viewer scoped by tenant, flag writes no suspension. Test expired/revoked children, concurrent last child, midnight schedule, three distinct runs and rollback on storage error. |
| 2E · enforce | (1) Add the guard and durable usage/outbox/block state alongside `EvidenceLog`. (2) Integrate `ToolDecider`, `ReadDecider`, final dispatch/read rechecks, and authenticated early-denial observation. (3) Implement reporter startup/retry/shutdown and restore. | Serialize final budget admission with the durable decision write. Recheck after slow PDP/authority changes. No remote calls under the evidence lock. Update chain head and in-memory state only after commit. Exercise one remaining slot with simultaneous requests, failed writes, and restarts. |
| 2R · Ranger | (1) Parse sparse behavior settings in strict governance YAML and validate references. (2) Compile into the reviewed bundle and show old/new limits, schedules, baselines and actions in `diff_bundles`. (3) Return typed PDP cause for explicit policy refusal vs timeout, stale revision or malformed reply. | Behavior settings affect bundle review and digest. Test invalid keys/tool references and diff of removed overrides. Existing Ranger policy decisions still match. The same external `policy_denied` can have two tested internal origins. |
| 2K · CLI | Implement `warpy anomalies [--run ID]` with the existing tenant and JSON conventions. Extend `warpy observe report` to explain simulated behavior verdicts and limit names. Develop against Phase 0 wire fixtures. | CLI tests cover empty result, filter, tenant isolation request parameters, stable JSON, and a server failure. Run against the actual control endpoint after 2C is merged. |

**Durability detail for 2E.** Either rebuild exact usage from durable decisions or maintain derived rows in the same transaction and test rebuilding them. Rolling-minute history alone cannot restore workflow lifetime caps or a containment that outlives the lookback. Keep cumulative workflow state through the root's usable lifetime, read counts through credential validity, daily totals through the UTC reset, and pending reports until acknowledged. On restart, gate traffic until state is ready. Exercise restoration under clock skew or non-monotonic record timestamps; an index on insertion order is not an event-time guarantee. An audit or guard write failure prevents dispatch/query.

**Exit.** Repeat the 30/31/35 fixture using two real components and an authenticated report. Compare control's durable action, boundary evidence and public reason. A healthy run concurrently using the same deployment still succeeds.

## Phase 3 · Wire the default stack and prove failure behavior

| Ticket | Work order | Required proof |
|---|---|---|
| 3R · reference/SDK | Wire guard startup and shutdown in `src/warpy/stack.py` and the reference data service. Add the runaway example and SDK/LangGraph tests. Reuse the direct unexpired data credential before and after containment. | Maya and her child are blocked at both boundaries. Dev and the nightly job still work. SDK surfaces `behavior_limit`; automatic resume/retry does not repeat a denied tool action. |
| 3E · enforce | Use threaded HTTP fixtures such as `tests/enforce/world.py` for delayed reports, authority lease expiry, concurrent admission, and crash/restart around local commit, report send, and acknowledgment. | Local block survives each interruption. A control commit followed by lost acknowledgment gives one suspension. A decision newly blocked at final recheck has no downstream effect and an auditable outcome. Repeated data rechecks charge once. |
| 3C · control | Integrate real reporting with existing SSE snapshot/ack and lease semantics. Exercise a stale or duplicated anomaly, child chain rejection, and unrelated tenants/runs. Validate any schema additions on an existing control database. | Capture durable commit time and rejection times. Simulate a reporter outage separately from authority-stream partition. Reopening the control database preserves anomalies and run status. |
| 3K · CLI | Update `docs/THREAT_MODEL.md` and `docs/OPERATOR_GUIDE.md` with tuning, meaning of a flag, reasons, recovery, per-instance limits, queued report lag and mandate escalation. | An operator can trace a local denial through the anomaly ID to control suspension, explain unaffected runs, and recover using existing authorized actions. |
| 3L · lead | Add reviewed reference defaults in the lead-owned `src/warpy/reference/claims/governance.yaml` after compiler support lands. Use a schedule-specific fixture for the 02:00–04:00 demo case. Define rollout for a coordinated installation, including all gateway/data/control versions and readiness before traffic resumes. | Fresh and upgraded reference installs run with conservative defaults. An installation with mixed binaries cannot advertise full behavior coverage. |

**Exit.** Live acceptance covers a fourth distinct **authorized** case with a three-case behavior cap. Use a test-specific mandate/fixture permitting four cases. The shipped sample permits only C-184, C-185 and C-200, so a fourth case there correctly yields `out_of_scope`. Check mandate exchange just outside the schedule and an otherwise valid pre-issued operation credential crossing the schedule boundary.

## Phase 4 · Learn offline and promote through governance

| Ticket | Work order | Required proof |
|---|---|---|
| 4L · lead | Implement pure `workflow_features`, `learn` and `deviations` in `core/baseline.py`. Version the feature definition; group by tenant, purpose/version and root workflow. Define eligible records, coverage, deduplication, nearest-rank p99, minimum 50 distinct eligible workflows, and per-feature zero/low-support handling. | Golden input gives exact peaks (calls/minute, calls/workflow, distinct resources, qualifying denials/minute, per-tool hourly peak, tools seen). Reordering or duplicate delivery leaves results unchanged. 49 workflows produce no baseline. |
| 4K · CLI | Implement `warpy behavior learn --since 14d --file PATH`. Use the existing tenant evidence export; filter timestamps locally. Check evidence integrity using the existing verification path and account for export coverage. Exclude global observe records and incomplete windows by documented rules. Atomically update only the candidate YAML baseline section and show sample sizes, time range and dropped workflows. | Fixture tests for invalid duration, mixed tenants, incomplete/duplicate data, tamper failure, repeated run, and preserving unrelated governance settings. The command cannot activate a bundle. Actual `plan → apply → approve` with a distinct approver activates it. |
| 4E · enforce | Evaluate only approved features; reuse the same admission keys and event definitions as the learner. Default `flag_ratio=1.5`, `deny_ratio=3`. A new tool or an eligible feature above flag threshold generates an auditable flag and can still dispatch if authorized. | On the normal enforce path, 2× an eligible p99 is flagged. A zero p99 or insufficient coverage never causes an immediate denial. Demonstrate parity between an offline replay and runtime observations on the same fixture. |
| 4R · reference | Add a small seeded end-to-end workflow for candidate creation, diff, approval and activation. Add a second tenant with a disjoint tool set and an unseen-but-authorized tool example. | A flag does not disable the run. The next operation and a different tenant remain unaffected. The demo identifies the applied bundle and baseline version. |

**Learned denials.** Ship flag-only first. To enable denial for a specific feature, require an explicit reviewed governance setting, a positive reviewed floor for that feature, and replay on a held-out time period. Define effective threshold as `min(declared cap, max(reviewed floor, deny_ratio × p99))` for comparable units. Features without a meaningful positive floor or matching runtime scope remain flag-only. Record sample size and false positives on known-good runs in the PR. Test 4× p99 with the floor below that value, an independent higher declared cap, and exactly the threshold. An authorized unseen tool raises a flag only. Direct evidence export returns tenant rows across boundary chains; use the control verifier's actual chain semantics and document missing boundary exports. Keep raw records, tokens and claim data out of Git.

**Shared learning vector.** For 50 eligible completed workflows, set the peak calls/minute to 2 for the first 49 and 4 for the last. Nearest-rank p99 selects sorted item 50, giving 4. In a later run, with a declared cap of 30, flag ratio 1.5, deny ratio 3 and an approved floor of 8, call 6 is at the flag threshold, call 7 flags, call 12 is at the learned deny threshold, and call 13 denies only with learned denial enabled. With flag-only settings all four remain eligible under the declared cap. Run the vector both in replay and against the gateway. For multi-instance fixtures compute observations at the enforcement key first, then take the workflow peak; count each eligible workflow once toward sample size.

**Exit.** A reviewed bundle activates alerts on real traffic. If learned denials are selected for release, the per-feature opt-in, floor, holdout results and 4× denial test are present. Otherwise record learned denial as pending and keep alerting active.

## Phase 5 · Qualify, review and release

| Ticket | Work order |
|---|---|
| 5K · CLI | Add a reproducible harness under `bench/` for the same workload with and without guard overhead. Record hardware, warm/cold counts, concurrency, sample size, p50/p95/p99, and upstream configuration. Report incremental guard p95 against the proposed <1 ms target and full added authorization p95 against Warpy’s ≤50 ms gate. Escalate any new dependency to lead. |
| 5R · reference | Put independently asserted live cases under `tests/reference/` with the `acceptance` mark. Run against the services in `.github/workflows/reference.yml`. Assert expected allows as well as denies, and inspect actual dispatch counts/receipts. |
| 5E · enforce | Run load, restart and partition probes. Capture worst time from durable suspension commit to rejection of new work at every managed boundary (≤30 s), clock uncertainty and local detection-to-control delay. Demonstrate the documented two-instance quota effect. |
| 5L · lead | Reconcile PRs, review-bot threads, tests and benchmark artifacts with the contract. Verify the resulting dev SHA. Open the reviewed release PR from `dev` to `main` for the owner when gates pass. |

Run the locked offline suite from the repository root:

```sh
uv sync --locked
uv run --locked pytest -ra -m 'not acceptance and not docker'
```

With the live infrastructure and environment from the reference workflow, run:

```sh
uv run --locked --extra postgres pytest tests/ranger -m docker -ra
uv run --locked --extra postgres warpy demo
uv run --locked --extra postgres warpy test acceptance -ra
```

The live selector currently collects `tests/reference -m acceptance`. An unwired test placed only in `acceptance/` will be skipped by that workflow. Record backend receipt absence on deny, evidence chain verification, observation of an unaffected run, actual elapsed propagation time, and upgrade/rollback behavior. A rollback of policy cannot reactivate a suspended run.

### Phase handoff for the lead

```text
Phase and integrated dev SHA
PRs and reviewed head SHAs by area
Tests executed and their results
Required checks and review-bot findings resolved or outstanding
Verified user-visible allow, deny and recovery examples
Unmeasured targets or known limitations
Requests for the lead, with exact files and owner
Exit gate passed or blocked, with reason and next eligible tickets
```
