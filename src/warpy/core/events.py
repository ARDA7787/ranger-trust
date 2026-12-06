"""Change-stream events: how warpy-control tells every boundary that authority changed.

warpy-control appends each event to its outbox in the same database transaction
as the change itself, with a strictly increasing ``seq``. Boundaries apply events
in ``seq`` order (see AuthorityState.apply) and acknowledge the last ``seq`` applied.

Event ``data`` shapes, by type:

    grant.issued        GrantState
    grant.revoked       {"grant_ids": [...], "revocation_id": str, "reason": str}
    deployment.updated  DeploymentState
    run.updated         RunState
    principal.updated   PrincipalState
    purpose.updated     PurposeState
    mandate.updated     MandateState
    approval.granted    ApprovalState
    policy.paused       {"tenant": str, "version": str}
    policy.activated    {"tenant": str, "version": str, "bundle": PolicyBundle}
"""

from pydantic import BaseModel

GRANT_ISSUED = "grant.issued"
GRANT_REVOKED = "grant.revoked"
DEPLOYMENT_UPDATED = "deployment.updated"
RUN_UPDATED = "run.updated"
PRINCIPAL_UPDATED = "principal.updated"
PURPOSE_UPDATED = "purpose.updated"
MANDATE_UPDATED = "mandate.updated"
APPROVAL_GRANTED = "approval.granted"
POLICY_PAUSED = "policy.paused"
POLICY_ACTIVATED = "policy.activated"

ALL_TYPES = [
    GRANT_ISSUED,
    GRANT_REVOKED,
    DEPLOYMENT_UPDATED,
    RUN_UPDATED,
    PRINCIPAL_UPDATED,
    PURPOSE_UPDATED,
    MANDATE_UPDATED,
    APPROVAL_GRANTED,
    POLICY_PAUSED,
    POLICY_ACTIVATED,
]


class Event(BaseModel):
    seq: int  # position in the outbox; strictly increasing
    tenant: str
    type: str
    at: float  # unix time the change was durably committed
    data: dict


class Heartbeat(BaseModel):
    """Sent on the stream every second. A replica that has applied everything up to
    ``head_seq`` may renew its freshness lease."""

    head_seq: int
    time: float
