# ADR 006: Grant-bound data enforcement and backend identity

Status: accepted for the reference path; Trino + Ranger remains a candidate

## Context

The data boundary must enforce the exact presented grant: two simultaneous
grants for the same person and purpose on different cases must see different
rows, and revoking one must stop its reads while the other keeps working.
Standing policy (who may read which dataset, which columns are masked for a
purpose) must also apply. Ranger's Trino plugin enforces standing row filters
and masks well, but whether an operation-scoped, signed identity can reach
Trino's row-filter evaluation without collapsing into a pooled or impersonated
user is unproven (WARPY_PLAN §4, spike S2).

## Decision

- **Reference path: a governed data adapter.** The claims data service verifies
  the operation credential, checks the read against the tool's manifest
  (`read_mismatch`), the purpose (`dataset_denied`), the grant scope of the
  grant and all ancestors (`out_of_scope`) and standing policy (`agent-data`),
  writes the decision, then runs SQL built by `warpy.enforce.data.build_select`
  in which the row filter (`key_column IN (...)` from the grant's resources) and
  the purpose's column masks (`redact`, `partial`, `null`) are part of the
  statement. The backend never returns unfiltered rows to warpy code.
- **Candidate path: Trino + Ranger.** `compile_ranger_policies` already emits,
  for the `trino` service and labelled with the bundle version:
  - a row-filter policy (policyType 2) per dataset that limits rows to keys
    bound to the current read principal in a binding table (no binding, no rows);
  - data-mask policies (policyType 1) per masked column, one item per purpose
    group (`redact` → `MASK`, `partial` → `MASK_SHOW_LAST_4`, `null` → `MASK_NULL`);
  - deny policies for each purpose's `denied_datasets`.
  These policies are **not yet verified** against a running Trino; the
  operation-scoped principal, its group mapping and the binding table are
  spike S2 work.

## Consequences

- The reference path is enforceable today with SQLite or Postgres and is what
  the acceptance tests exercise.
- Moving to Trino changes where the SQL restrictions are applied, not the
  decision pipeline; both paths share the same bundle and fixtures.
- A dataset is eligible for protected reads only behind an enforcing path; a
  direct route with the legacy shared credential must be closed at cutover.
