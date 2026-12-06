# warpy

Open-source AI agent governance on Apache Ranger.

Warpy answers one question for every protected tool call and data read:

> Can agent A, acting for human H, for purpose P, call tool T or read data D **now**?

It replaces one shared agent credential with per-task **grants** that you can revoke
one at a time. Revocation cascades to delegated child agents within 30 s. Grants are
enforced at the tool gateway **and** at the data boundary, and every decision is
written, before anything runs, to an unsampled, hash-chained evidence trail.

## The story in six lines

1. Maya and Dev share one claims-assistant deployment; a nightly report job uses it too.
2. The claims system vouches for each task: "Maya, case C-184, purpose claim-review@3".
3. Warpy issues Maya's run its own grant; her run delegates a narrower grant to a document specialist.
4. Maya withdraws: her grant, her queued work and her specialist are rejected at every boundary.
5. Dev's run and the nightly job (on its own sponsor-approved mandate) keep working.
6. `warpy trace` reconstructs who did what, under whose authority, and what is missing.

## Architecture

```
 Claims app ──task assertion (sub, case, purpose)──┐
                                                    ▼
 Agent runtime (LangGraph + warpy SDK) ──RFC 8693 exchange──► warpy-control :8700
   runs, delegate() → child runs                               registry · grants + issuer · mandates
        │ grant JWT                                            revocation (cascade) · SSE stream + acks
        ▼                                                      evidence store (hash chain, checkpoints)
 Tool gateway :8701 (MCP) ◄──── stream + lease ────────────────┤  policy bundles ──► Apache Ranger
   verify → replica check → scope → policy → approval?          │
   → DURABLE DECISION → operation credential → dispatch         │
        ▼                                                       │
 Claims MCP server :8702 ──operation credential──► Claims data service :8703 (data boundary)
                                                     verify exact read + grant → DURABLE DECISION
                                                     → row filter + masks in SQL → receipt
 Decisions, outcomes and receipts from both boundaries flow back to control's evidence store.
```

Details: [WARPY_PLAN.md](WARPY_PLAN.md) (design and why) and
[docs/CONTRACTS.md](docs/CONTRACTS.md) (exact APIs, tokens, events, reason codes).

## Quickstart

```bash
uv sync
uv run warpy up        # local reference stack, Maya/Dev/scheduler scenario seeded; Ctrl+C stops it
uv run warpy demo      # in another terminal (or alone): runs the whole story in a temp dir
```

`warpy up` prints every component URL and the local dev operator tokens. No Docker
needed; Ranger, Trino and Keycloak run only in the optional compose stack (`deploy/compose`).

## CLI cheat sheet

Global options go **before** the command: `warpy [--control-url URL] [--token T] [--tenant T] [--json] <command>`
(env: `WARPY_CONTROL_URL`, `WARPY_TOKEN`, `WARPY_TENANT`). Without `--token`, each command
uses the local dev token for the role it needs: viewer for reads, responder to revoke or
suspend, author to propose, approver to approve.

| Task | Command |
|---|---|
| Start / demo | `warpy up [--dir .warpy] [--ports default]` · `warpy demo` |
| Policy as code | `warpy plan [governance.yaml]` · `warpy apply [file]` · `warpy approve <version>` · `warpy bundles` · `warpy rollback <version>` |
| Ranger | `warpy ranger sync` · `warpy ranger drift` (`--ranger-url --ranger-user --ranger-password`) |
| Grants | `warpy grant ls [--subject --status --deployment]` · `warpy grant tree <grant_id>` |
| Blast radius (dry run) | `warpy preview revoke <grant_id>` · `warpy preview suspend <deployment_id>` |
| Revoke / withdraw | `warpy revoke <grant_id> --reason "..."` · `warpy withdraw <principal> [--purpose --resource]` |
| Suspend / resume | `warpy suspend deployment\|run\|mandate <id>` · `warpy resume deployment\|mandate <id>` |
| Did it land? | `warpy acks <revocation_id> [--wait 30]` (exit 1 unless every boundary acked within 30 s) |
| High-risk approval | `warpy approve-op <op_hash> [--ttl 600]` |
| Evidence | `warpy trace <operation_id>` · `warpy export [--out file]` · `warpy evidence verify` · `warpy evidence checkpoint` |
| Registry | `warpy deployments` · `warpy boundaries` · `warpy sightings` |
| Migration | `warpy routes map` · `warpy routes add ...` · `warpy observe report` · `warpy cutover verify --key <shared key>` |
| Tests | `warpy test acceptance` · `warpy bench` |

Day-2 operations: [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md).

## Repository map

| Path | What |
|---|---|
| `src/warpy/core` | Shared types and pure logic (scope narrowing, authority state, evidence chain) |
| `src/warpy/control` | warpy-control: registry, token exchange, revocation stream, evidence |
| `src/warpy/enforce` | Enforcement library: replica + lease, gateway, data decisions, local evidence log |
| `src/warpy/ranger` | governance.yaml compiler, Ranger service definitions, admin sync and drift |
| `src/warpy/sdk`, `src/warpy/reference` | Runtime SDK (GovernedRun, delegate) and the claims reference scenario |
| `src/warpy/cli` | This CLI |
| `docs/` | [CONTRACTS](docs/CONTRACTS.md), [OPERATOR_GUIDE](docs/OPERATOR_GUIDE.md), [THREAT_MODEL](docs/THREAT_MODEL.md), [SECURITY](docs/SECURITY.md) |

Contributing: read [AGENTS.md](AGENTS.md) (ownership, branches, simple-code rules) first.

## Status and honest limits

- **Pre-release.** Components are built in parallel on `agent/*` branches and merged into
  `dev`. The CLI is tested offline against a fake control plane; end-to-end acceptance
  tests and benchmarks come next, so the 50 ms p95 and 30 s revocation targets are
  **not yet measured**.
- The default local stack uses SQLite and a local policy engine. Ranger PDP, Trino and
  Keycloak are optional containers; their integration is still being proven (WARPY_PLAN §9, Phase 0).
- Dev keys are generated at start-up and dev operator tokens are public: `warpy up` is for
  evaluation only, never production.
- Out of scope (as in the PRD): prompt-injection detection, behaviour scoring, exhaustive
  discovery, attribution behind indistinguishable shared credentials, and guaranteed
  cancellation of external actions that already committed. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

License: Apache-2.0.
