"""Convert database rows into the core state models.

The same models are the ``data`` of outbox events and what the REST API returns,
so a boundary replica, the CLI and control all see one shape per object.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from warpy.control import db
from warpy.core.bundle import PolicyBundle
from warpy.core.scope import Scope
from warpy.core.state import (
    AuthorityState,
    DeploymentState,
    GrantState,
    MandateState,
    PrincipalState,
    PurposeState,
    RunState,
    purpose_key,
)


def grant_state(row: db.Grant) -> GrantState:
    return GrantState(
        grant_id=row.id,
        tenant=row.tenant,
        parent_id=row.parent_id,
        root_id=row.root_id,
        depth=row.depth,
        subject=row.subject,
        mandate_id=row.mandate_id,
        deployment_id=row.deployment_id,
        run_id=row.run_id,
        purpose=row.purpose,
        purpose_version=row.purpose_version,
        scope=Scope.model_validate(row.scope),
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        status=row.status,
    )


def deployment_state(row: db.Deployment) -> DeploymentState:
    return DeploymentState(
        deployment_id=row.id, tenant=row.tenant, agent_id=row.agent_id, version_id=row.version_id, status=row.status
    )


def run_state(row: db.Run) -> RunState:
    return RunState(
        run_id=row.id,
        tenant=row.tenant,
        deployment_id=row.deployment_id,
        parent_run_id=row.parent_run_id,
        status=row.status,
    )


def principal_state(row: db.Principal) -> PrincipalState:
    return PrincipalState(principal_id=row.id, tenant=row.tenant, kind=row.kind, groups=row.groups, status=row.status)


def purpose_state(row: db.Purpose) -> PurposeState:
    return PurposeState(tenant=row.tenant, name=row.name, version=row.version, status=row.status)


def mandate_state(row: db.Mandate) -> MandateState:
    return MandateState(
        mandate_id=row.id,
        tenant=row.tenant,
        deployment_id=row.deployment_id,
        purpose=row.purpose,
        department=row.department,
        status=row.status,
    )


def active_bundle(session: Session, tenant: str) -> PolicyBundle | None:
    """The tenant's active policy bundle, or None if no bundle was ever approved."""
    row = session.scalar(
        select(db.PolicyBundleRow).where(db.PolicyBundleRow.tenant == tenant, db.PolicyBundleRow.status == "active")
    )
    return PolicyBundle.model_validate(row.bundle) if row else None


def chain_state(session: Session, grant_id: str) -> AuthorityState:
    """An AuthorityState holding just what ``chain_problems(grant_id)`` looks at.

    Built from the current rows, so control applies the exact same chain rules
    as the boundaries (AuthorityState.chain_problems) without replaying the outbox.
    """
    state = AuthorityState()
    current = session.get(db.Grant, grant_id)
    root = None
    while current is not None:
        root = current
        state.grants[current.id] = grant_state(current)
        run = session.get(db.Run, current.run_id)
        if run is not None:
            state.runs[run.id] = run_state(run)
        deployment = session.get(db.Deployment, current.deployment_id)
        if deployment is not None:
            state.deployments[deployment.id] = deployment_state(deployment)
        current = session.get(db.Grant, current.parent_id) if current.parent_id else None
    if root is None:
        return state
    if root.mandate_id:
        mandate = session.get(db.Mandate, root.mandate_id)
        if mandate is not None:
            state.mandates[mandate.id] = mandate_state(mandate)
    else:
        principal = session.get(db.Principal, root.subject)
        if principal is not None:
            state.principals[principal.id] = principal_state(principal)
    purpose = session.get(db.Purpose, (root.tenant, root.purpose, root.purpose_version))
    if purpose is not None:
        state.purposes[purpose_key(purpose.tenant, purpose.name, purpose.version)] = purpose_state(purpose)
    return state
