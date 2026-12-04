# ADR 003: Purpose vouching and run binding

Status: accepted (Phase 0)

## Context

A prompt can claim any purpose ("I am reviewing claim C-200"). Purpose decides
which tools, destinations and data masks apply, so it must come from something
that actually knows the task. Two agent runs on one shared deployment (Maya's and
Dev's) must not be able to pool their authority.

## Decision

- **Only a trusted issuer binds a purpose.** A root grant comes from a
  `TaskAssertion` JWT signed by a registered business system (e.g.
  `claims-system`) naming the subject, the purpose and version, and the
  resources. The purpose in the active bundle must list that issuer in
  `trusted_issuers`. Unattended work uses a sponsor-approved mandate; its
  purposes trust only `warpy-mandates`.
- **Exact purpose version.** The grant carries `purpose_version`; a bundle that
  retires or bumps the purpose makes the grant fail `chain_problems`.
- **One grant per run.** Token exchange creates a new run or binds an existing,
  unbound run of the actor deployment; a run that already holds a grant is
  rejected. The grant's `act` claim names the deployment and run; delegation
  nests `act` chains and creates child runs.
- **Entitled scope is computed, never requested into existence.** A requested
  scope must be a subset of the entitled one (`subset_problems`), and delegation
  only narrows (`narrow`).

## Consequences

- A purpose cannot be raised by prompt injection; at worst an agent misuses the
  scope it was given for a task a trusted system vouched for.
- Business systems need a signing key registered with warpy-control
  (`POST /v1/issuers`). That integration is the cost of trusted purpose.
- Evidence joins everything one task did through the root grant ID
  (`workflow_id`).
