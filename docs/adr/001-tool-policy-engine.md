# ADR 001: Tool policy engine: Ranger PDP and the local evaluator

Status: accepted (Phase 0), revisit after spike S4 measurements

## Context

Every tool call needs a standing-policy answer: may this subject (person or
mandate) and this deployment invoke `server/tool` for this purpose (CONTRACTS §5
step 9)? Delegation needs the same kind of answer (`delegate`, §3c). Apache
Ranger is the system of record for standing policy in the target estates, and
Ranger 2.9 adds a standalone PDP (`authorizeMulti`). The PDP is new, heavy to run
(JVM, Admin, database) and its wire format may still change. The default dev
stack (`warpy up`) must run in one Python process without Docker.

## Decision

- Policy lives in `governance.yaml`, is compiled into a `PolicyBundle`
  (`warpy.ranger.compiler`) and published two ways: to boundaries through
  warpy-control, and to Ranger Admin (`warpy.ranger.admin`) as `agent-tools` /
  `agent-data` policies with the bundle version in their labels.
- The engine sits behind the `PolicyEngine` protocol (`warpy.enforce.policy`)
  with two implementations:
  - `LocalPolicyEngine`: `warpy.core.bundle.evaluate`, a deliberate subset of
    Ranger semantics (explicit deny wins, then any allow, else deny; resource
    and condition patterns with a trailing `*`; a missing context value never
    matches). **Default for the dev stack.**
  - `RangerPdpEngine(url)`: the same requests sent to Ranger's PDP.
- The compiler only emits constructs both engines interpret the same way
  (service defs use `RangerSimpleMatcher` conditions and the default resource
  matcher, `enableDenyAndExceptionsInPolicies`, no exceptions, no policy
  priorities, no tag policies).

## Consequences

- Same fixtures, same answers: the bake-off (S4) runs the reference decisions
  against both engines; a divergence is a compiler bug or a reason to narrow
  the subset.
- Operators who already run Ranger see and audit warpy's standing policy in the
  Ranger UI; policy changes still flow through `warpy plan` / `apply` so the
  bundle stays the source of truth, and `RangerAdmin.drift` reports hand edits.
- Ranger's polling delay applies only to standing policy. Grant revocation never
  depends on it (ADR 002).
- Not yet verified against a running Ranger PDP: latency (p95 target from S1)
  and the exact PDP request format.
