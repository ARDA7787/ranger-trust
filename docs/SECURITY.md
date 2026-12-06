# Security policy

## Supported versions

Warpy is pre-release (0.x). Security fixes go to the `dev` branch and the next
release; there are no backports yet.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability.

- Use GitHub's private vulnerability reporting on this repository
  (Security tab → "Report a vulnerability").
- Include: affected component and version/commit, steps to reproduce, impact, and
  any suggested fix. A failing test is the most useful report.

What to expect: an acknowledgement within 5 working days, an initial assessment
within 10, and coordinated disclosure once a fix is available (target: 90 days or
less). We credit reporters unless they ask us not to.

## What counts as a vulnerability

Anything that breaks a guarantee in docs/THREAT_MODEL.md, in particular:

- an allow decision that should have been a deny (scope, purpose, tenant, revocation,
  approval, masks, row filters), or a deny path that fails open;
- a revoked grant that keeps working after its boundary's lease expires;
- delegation that widens scope or lifetime;
- forged, replayed or cross-audience tokens being accepted;
- evidence that can be altered or dropped without `warpy evidence verify` noticing;
- secrets or full tokens written to logs, evidence or CLI output.

Not vulnerabilities: anything listed as out of scope in the threat model, and the
public local dev tokens / generated dev keys used by `warpy up` (they exist for
local evaluation only).

## Hardening checklist for deployments

- Replace every dev operator token; issue one token per person and role.
- Keep author and approver tokens with different people.
- Run control on Postgres with backups; keep the issuer and checkpoint keys in a KMS
  or Vault (not yet built in: see the threat model).
- Put TLS on every hop; restrict control's admin API to operator networks.
- Schedule `warpy evidence checkpoint` and store the output outside warpy.
- Run `warpy cutover verify` after retiring any shared credential, and `warpy ranger drift`
  after every policy change.
