"""Withdrawing authority: grant revocation (cascading), and suspending what grants depend on.

Revocation is ONE transaction: a recursive CTE on ``parent_id`` finds the grant
and every descendant, they are all marked ``revoked``, a revocation row is
written, and one ``grant.revoked`` event is appended. When the transaction
commits, the revocation is durably accepted; boundaries then learn of it through
the change stream.

Revocations are tombstones: nothing in warpy-control ever sets a revoked grant
back to ``active`` (there is no un-revoke, and rollbacks never touch grants).

Suspending a deployment, mandate or principal is also here, because each of
those makes grants unusable (``chain_problems`` checks them at every boundary);
mandate suspension and SCIM deprovisioning additionally revoke the grants.
"""

import time
from dataclasses import dataclass

from sqlalchemy import bindparam, select, text, update
from sqlalchemy.orm import Session

from warpy.control import db, states
from warpy.control.outbox import append_event
from warpy.core import events, ids
from warpy.core.scope import Scope

# Works on SQLite and Postgres. Both halves filter by tenant, so a tree can never
# reach into another tenant even if IDs were somehow mixed up.
_TREE_SQL = text(
    """
    WITH RECURSIVE tree(id) AS (
        SELECT id FROM grants WHERE id IN :roots AND tenant = :tenant
        UNION
        SELECT g.id FROM grants g JOIN tree t ON g.parent_id = t.id WHERE g.tenant = :tenant
    )
    SELECT id FROM tree
    """
).bindparams(bindparam("roots", expanding=True))


@dataclass
class RevocationResult:
    revocation_id: str
    seq: int
    committed_at: float
    grant_ids: list[str]

    def as_dict(self) -> dict:
        return {
            "revocation_id": self.revocation_id,
            "seq": self.seq,
            "committed_at": self.committed_at,
            "grant_ids": self.grant_ids,
        }


def tree_ids(session: Session, tenant: str, root_ids: list[str]) -> list[str]:
    """IDs of the given grants and all their descendants (recursive CTE), sorted."""
    if not root_ids:
        return []
    rows = session.execute(_TREE_SQL, {"roots": list(root_ids), "tenant": tenant})
    return sorted(row[0] for row in rows)


def revoke_trees(
    session: Session, tenant: str, root_ids: list[str], reason: str, requested_by: str, target: str
) -> RevocationResult:
    """Revoke the given grants and all descendants, in the caller's transaction."""
    grant_ids = tree_ids(session, tenant, root_ids)
    now = time.time()
    session.execute(
        update(db.Grant)
        .where(db.Grant.id.in_(grant_ids), db.Grant.tenant == tenant, db.Grant.status == "active")
        .values(status="revoked", revoked_at=now)
    )
    revocation_id = ids.new_id(ids.REVOCATION)
    event = append_event(
        session,
        tenant,
        events.GRANT_REVOKED,
        {"grant_ids": grant_ids, "revocation_id": revocation_id, "reason": reason},
    )
    session.add(
        db.Revocation(
            id=revocation_id,
            tenant=tenant,
            seq=event.seq,
            committed_at=event.at,
            reason=reason,
            requested_by=requested_by,
            target=target,
            grant_ids=grant_ids,
        )
    )
    session.flush()
    return RevocationResult(revocation_id, event.seq, event.at, grant_ids)


def preview_revoke(session: Session, grant: db.Grant) -> dict:
    """What revoking ``grant`` would affect (its active subtree). Changes nothing."""
    affected = [
        row
        for row in session.scalars(select(db.Grant).where(db.Grant.id.in_(tree_ids(session, grant.tenant, [grant.id]))))
        if row.status == "active"
    ]
    return {
        "grants": sorted(g.id for g in affected),
        "runs": sorted({g.run_id for g in affected}),
        "deployments": sorted({g.deployment_id for g in affected}),
        "subjects": sorted({g.subject for g in affected}),
    }


def active_root_grants(session: Session, tenant: str, **filters: str) -> list[db.Grant]:
    """Active root grants of a tenant, filtered by column values (e.g. subject="maya")."""
    query = select(db.Grant).where(db.Grant.tenant == tenant, db.Grant.parent_id.is_(None), db.Grant.status == "active")
    for column, value in filters.items():
        query = query.where(getattr(db.Grant, column) == value)
    return list(session.scalars(query))


def revoke_subject(
    session: Session, principal: db.Principal, reason: str, requested_by: str, purpose: str | None, resource: str | None
) -> RevocationResult:
    """Revoke a person's root grants (and their trees), optionally only for a purpose or resource."""
    roots = active_root_grants(session, principal.tenant, subject=principal.id)
    if purpose is not None:
        roots = [g for g in roots if g.purpose == purpose]
    if resource is not None:
        roots = [g for g in roots if resource in Scope.model_validate(g.scope).resources]
    return revoke_trees(
        session, principal.tenant, [g.id for g in roots], reason, requested_by, target=f"subject:{principal.id}"
    )


def disable_principal(session: Session, principal: db.Principal, requested_by: str) -> RevocationResult:
    """Offboarding revokes the person's grants and suspends the mandates they sponsor."""
    principal.status = "disabled"
    append_event(
        session, principal.tenant, events.PRINCIPAL_UPDATED, states.principal_state(principal).model_dump(mode="json")
    )
    roots = active_root_grants(session, principal.tenant, subject=principal.id)
    sponsored = session.scalars(select(db.Mandate).where(
        db.Mandate.tenant == principal.tenant, db.Mandate.sponsor == principal.id, db.Mandate.status == "active"
    )).all()
    for mandate in sponsored:
        mandate.status = "suspended"
        append_event(session, mandate.tenant, events.MANDATE_UPDATED, states.mandate_state(mandate).model_dump(mode="json"))
        roots.extend(active_root_grants(session, principal.tenant, mandate_id=mandate.id))
    return revoke_trees(
        session, principal.tenant, [g.id for g in roots], "principal deprovisioned", requested_by, f"subject:{principal.id}"
    )


def suspend_mandate(session: Session, mandate: db.Mandate, reason: str, requested_by: str) -> RevocationResult:
    """Suspend a mandate and revoke every grant issued under it."""
    mandate.status = "suspended"
    append_event(session, mandate.tenant, events.MANDATE_UPDATED, states.mandate_state(mandate).model_dump(mode="json"))
    roots = active_root_grants(session, mandate.tenant, mandate_id=mandate.id)
    return revoke_trees(session, mandate.tenant, [g.id for g in roots], reason, requested_by, f"mandate:{mandate.id}")


def suspend_deployment(session: Session, deployment: db.Deployment) -> list[str]:
    """Suspend a deployment and all its active runs. Returns the suspended run IDs.

    Resuming the deployment later does NOT resume these runs: recovery never
    restores authority that was withdrawn during an incident.
    """
    deployment.status = "suspended"
    append_event(
        session, deployment.tenant, events.DEPLOYMENT_UPDATED, states.deployment_state(deployment).model_dump(mode="json")
    )
    runs = list(session.scalars(select(db.Run).where(db.Run.deployment_id == deployment.id, db.Run.status == "active")))
    suspended = []
    for run in runs:
        suspend_run(session, run)
        suspended.append(run.id)
    return suspended


def suspend_run(session: Session, run: db.Run) -> None:
    run.status = "suspended"
    append_event(session, run.tenant, events.RUN_UPDATED, states.run_state(run).model_dump(mode="json"))
