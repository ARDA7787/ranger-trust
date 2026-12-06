# ADR 002: Grant-store consistency and the replica lease

Status: accepted (Phase 0)

## Context

A revoked grant (and every delegated descendant) must stop working at every
boundary within 30 s, including while a boundary is partitioned from
warpy-control. Boundaries cannot call control on every tool call: that couples
the hot path to control's availability and latency. Ranger's own policy
distribution polls, so it cannot be the revocation path.

## Decision

- **One durable commit.** Revocation is one database transaction that marks
  the grant and all descendants `revoked` (recursive CTE on `parent_id`) and
  appends a `grant.revoked` event to an outbox with a monotonically increasing
  `seq`. Commit time is the revocation's acceptance time. Revocations are
  tombstones; nothing reactivates a revoked grant.
- **Ordered change stream.** Boundaries hold an `AuthorityState` replica built
  from `GET /v1/snapshot` plus `GET /v1/stream?since=N` (SSE). Applying events
  1..seq always yields the same state.
- **Lease, fail closed.** A replica extends `lease_until = now + 10 s` only on a
  heartbeat whose `head_seq` it has already applied. When the lease expires
  every decision is `deny` / `stale_authority`. Boundaries acknowledge the seq
  and policy versions they applied (`POST /v1/boundaries/{id}/ack`).
- **Per-call recheck.** The gateway and the data service evaluate
  `chain_problems` (grant and all ancestors) on every call and read.

## Consequences

- Worst-case revocation latency is bounded by stream delay while connected,
  and by the lease (10 s) while partitioned, both under the 30 s gate.
- A control outage longer than the lease stops all protected work. That is the
  intended trade: availability yields to revocability.
- Revocation latency is measurable per boundary from the acks
  (`GET /v1/revocations/{id}`).
