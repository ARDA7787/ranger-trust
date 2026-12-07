# Warpy operator guide

Day-2 operations with the `warpy` CLI: who may do what, and the commands for the
situations you will actually meet. Every command talks to warpy-control's REST API
(docs/CONTRACTS.md §4); add `--json` before the command for machine-readable output.

```bash
export WARPY_CONTROL_URL=https://warpy-control.internal:8700
export WARPY_TENANT=acme
export WARPY_TOKEN=<your operator token>      # never paste tokens into tickets or chat
```

Without `WARPY_TOKEN`, the CLI uses the public local dev token for the role each
command needs (`dev-viewer`, `dev-responder`, ...). That only works on a local `warpy up`.

## 1. Roles

Control maps each operator token to one role. Every write role can also read.

| Role | Can | Typical holder |
|---|---|---|
| `viewer` | Read grants, registry, routes, evidence (`grant ls`, `trace`, `export`, `acks`) | Auditors, support |
| `author` | Propose policy bundles (`apply`) | Platform engineers |
| `approver` | Approve or roll back bundles (`approve`, `rollback`) and approve single high-risk operations (`approve-op`) | Security / policy owners |
| `responder` | Revoke, withdraw, suspend, resume, register routes, sign evidence checkpoints | On-call / incident response |

Separation of duties is enforced by control: the approver of a bundle must differ
from its author (`403` otherwise). Keep author and approver tokens with different people.
Evidence reads are themselves logged (who read what, when).

## 2. Withdraw one person's delegation

Maya says "stop acting for me" (or the claims app does it for her):

```bash
warpy grant ls --subject maya --status active    # what she has delegated
warpy withdraw maya                               # all her root grants and their trees
warpy withdraw maya --resource case:C-184         # or just one case
warpy withdraw maya --purpose claim-review        # or just one purpose
warpy acks <revocation_id> --wait 30              # every boundary applied it?
```

Dev's grants and mandate-based jobs are untouched: only grants whose root subject is
Maya (and their delegated descendants) are revoked.

## 3. Revoke one grant

```bash
warpy grant tree grt_123                     # the grant and everything delegated from it
warpy preview revoke grt_123                 # dry run: grants, runs, deployments, subjects affected
warpy revoke grt_123 --reason "INC-42: unexpected export attempt"
warpy acks rvk_456                           # exit 0 only if all boundaries acked within 30 s
```

Revocation is one database transaction over the grant and all descendants. It is a
tombstone: nothing, not even a policy rollback, makes a revoked grant active again.

**Reading `acks`.** `✔ acked` with latency = applied in time. `… pending` = not yet
(re-run, or use `--wait`). `✘ overdue` / `✘ late` = a boundary missed the 30 s target:
check `warpy boundaries`. A boundary whose lease has expired denies everything
(`stale_authority`), so a disconnected boundary fails closed, but investigate it.

## 4. Incident: a deployment is compromised

```bash
warpy preview suspend dep-claims-assistant   # dry run: runs and grants it would stop
warpy suspend deployment dep-claims-assistant
warpy grant ls --deployment dep-claims-assistant
warpy boundaries                              # all boundaries current (ack seq, lease fresh)?
```

Suspending a deployment suspends its active runs; every grant held by it, and every
grant delegated from those, stops working at both boundaries. Narrower options:

```bash
warpy suspend run run_789                    # one run only
warpy suspend mandate mdt-nightly-quality    # an unattended job; its grants are revoked
```

After the fix: `warpy resume deployment <id>` / `warpy resume mandate <id>`. Resuming
does not restore revoked grants; runs must obtain new ones.

## 5. Approve a high-risk operation

High-risk tools (`risk: high` in governance.yaml) are denied with reason
`approval_required` and an `op_hash` bound to the exact tenant, grant, tool and
arguments. To allow that one call:

```bash
warpy trace op_abc                           # check who asks, for whom, why, with what arguments
warpy approve-op sha256:... --ttl 600        # approver role
```

The agent retries the identical call within the TTL. A changed argument produces a
different hash and is denied again.

## 6. Reconstruct what happened

```bash
warpy trace op_abc
```

The trace shows the gateway decision (✔/✘, reason, subject, deployment, run, grant,
purpose, resource, recipient, policy version), each data read it caused with its own
decision, restrictions (rows, masks) and receipt, then a **MISSING** section listing
allowed operations without a final outcome (e.g. dispatched, never confirmed).
Records marked "observe mode: NOT enforced" were recorded but not applied.

Evidence integrity and hand-off:

```bash
warpy evidence verify                         # exit 1 if any hash chain or checkpoint is broken
warpy evidence checkpoint                     # responder: sign the current chain head (Ed25519)
warpy export --out acme-evidence.json         # records, outcomes, checkpoints, public key
```

Run `evidence checkpoint` on a schedule (e.g. hourly) and store the output outside
warpy; a later `verify` then proves nothing before the checkpoint changed.

## 7. Change policy

Publication uses the configured Ranger Admin, Ranger PDP, and native Trino
services. Configure the operator shell with the deployment values:

| Variable | Value |
|---|---|
| `WARPY_RANGER_URL` | Ranger Admin base URL |
| `WARPY_RANGER_PDP_URL` | Ranger PDP base URL |
| `WARPY_RANGER_USER`, `WARPY_RANGER_PASSWORD` | Ranger Admin credentials |
| `WARPY_TRINO_URL` | Trino HTTPS URL |
| `WARPY_TRINO_SIGNING_KEY_FILE` | Path to the dedicated Trino JWT signing key |
| `WARPY_TRINO_CA_FILE` | Path to the CA used to verify Trino |
| `WARPY_DATABASE_URL`, `WARPY_CLAIMS_DATABASE_URL` | PostgreSQL connection URLs for the reference stack |

```bash
warpy plan governance.yaml
warpy apply governance.yaml
warpy approve v8
warpy boundaries
warpy ranger drift
warpy bundles
warpy rollback v7
```

A separate operator approves the proposed bundle. Publication pauses protected
operations, applies the approved revision in Ranger, checks the loaded PDP and
Trino policies, and activates the bundle. A failed check leaves the protected
routes paused. Fix the reported deployment problem and retry publication.
`warpy ranger sync` republishes the approved revision using the same checks.
Use `warpy boundaries` to verify the activated version after publication.
Grant revocations persist through rollback.

## 8. Migrate off the shared credential

1. **Inventory.** `warpy routes map` lists every route with coverage `enforced`,
   `observable` or `unknown` (worst first). Add missing ones:
   `warpy routes add --id direct:claims-shared-key --kind direct --target https://... --credential claims-shared-key`.
2. **Observe.** Run the gateway in observe mode, then `warpy observe report`: would-be
   denials grouped by reason, tool and subject, and the tools each deployment and
   purpose actually used (a least-privilege starting point for governance.yaml).
3. **Find strays.** `warpy sightings` shows calls with no or invalid token;
   `warpy deployments` flags idle deployments.
4. **Cut over.** Disable the shared key at the target, then prove it:

   ```bash
   WARPY_LEGACY_KEY=<the old shared key> warpy cutover verify --credential claims-shared-key
   ```

   Every route registered with that credential is probed with the key (header
   `X-Claims-Api-Key` by default; `--header` to change, `--target URL` to add probes).
   Only `401`/`403` passes. An accepted call, an unreachable route, an unexpected status
   or a non-HTTP route all count as **not verified**, and the command exits 1.

## 9. Exit codes

`0` success · `1` failure (server error with its detail on stderr, unreachable control,
unacked revocation, broken evidence, Ranger drift, cutover not verified) · `2` usage error.
