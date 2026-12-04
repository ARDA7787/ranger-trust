# ADR 005: Evidence integrity

Status: accepted (Phase 0)

## Context

Auditors must be able to answer "what did this agent do for this person, and
under which authority" for every protected call, including denied ones and
calls whose outcome is unknown. Sampled logs or logs written after the action
cannot answer that, and logs an administrator can edit silently cannot be
trusted.

## Decision

- **Decide, record, then act.** Each boundary writes a `DecisionRecord`
  durably (SQLite, `synchronous=FULL`) before dispatching a call or running a
  read. If the write fails the answer is `evidence_unavailable` and nothing is
  dispatched. Allow and deny verdicts are both recorded; nothing is sampled.
- **Outcomes are separate rows** (`dispatched`, `confirmed`, `failed`,
  `outcome_unknown`, ...) keyed by `operation_id`, carrying the target's
  receipt (e.g. data `query_id` and `row_count`). Trace queries report every
  allowed operation without a terminal outcome as `missing`.
- **Hash chains.** Each record stores the previous record's hash at the same
  boundary (`warpy.core.evidence.seal`); the store keeps its own chain on
  ingest. Signed checkpoints (Ed25519 over the chain head) pin the history so
  later truncation is detectable. `GET /v1/evidence/verify` checks all three.
- **Joins.** Data reads point at their tool operation (`parent_operation_id`)
  and all of a task's records share `workflow_id` = root grant ID.
- Evidence reads are themselves logged.

## Consequences

- Removing or editing a record breaks a chain; removing the newest records is
  detected against the last checkpoint.
- The evidence write is on the hot path; its latency is part of the gateway
  budget.
- The export bundle (`docs/formats/export-bundle.schema.json`) is verifiable
  offline with the published public key.
