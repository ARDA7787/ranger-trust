"""AuthorityState: everything a boundary needs to know to decide, and how events change it.

warpy-control serves a snapshot of this state (GET /v1/snapshot) and then a
stream of events. A boundary replica (warpy.enforce) keeps one AuthorityState,
applies events in order, and decides only from it. Because control and the
replicas share this exact code, they cannot disagree about what an event means.

Note: freshness (the lease) is NOT tracked here. That is the replica's job.
"""

import time
from typing import Literal

from pydantic import BaseModel

from warpy.core import events
from warpy.core.bundle import PolicyBundle
from warpy.core.events import Event
from warpy.core.scope import Scope


class GrantState(BaseModel):
    grant_id: str
    tenant: str
    parent_id: str | None = None
    root_id: str
    depth: int = 0  # 0 for a root grant, parent depth + 1 for a child
    subject: str  # principal ID, or "mandate:<id>"
    mandate_id: str | None = None
    deployment_id: str
    run_id: str
    purpose: str
    purpose_version: int
    scope: Scope
    issued_at: float
    expires_at: float
    status: Literal["active", "revoked"] = "active"


class DeploymentState(BaseModel):
    deployment_id: str
    tenant: str
    agent_id: str
    version_id: str
    status: Literal["active", "suspended"] = "active"


class RunState(BaseModel):
    run_id: str
    tenant: str
    deployment_id: str
    parent_run_id: str | None = None
    status: Literal["active", "suspended", "finished"] = "active"


class PrincipalState(BaseModel):
    principal_id: str
    tenant: str
    kind: Literal["person", "workload"] = "person"
    groups: list[str] = []
    status: Literal["active", "disabled"] = "active"


class PurposeState(BaseModel):
    tenant: str
    name: str
    version: int
    status: Literal["active", "retired"] = "active"

    @property
    def key(self) -> str:
        return purpose_key(self.tenant, self.name, self.version)


class MandateState(BaseModel):
    mandate_id: str
    tenant: str
    deployment_id: str
    purpose: str
    department: str
    status: Literal["active", "suspended"] = "active"


class ApprovalState(BaseModel):
    tenant: str
    op_hash: str  # digest of the exact operation that was approved
    approver: str
    expires_at: float


def purpose_key(tenant: str, name: str, version: int) -> str:
    return f"{tenant}/{name}@{version}"


class AuthorityState(BaseModel):
    seq: int = 0  # last event applied
    grants: dict[str, GrantState] = {}
    deployments: dict[str, DeploymentState] = {}
    runs: dict[str, RunState] = {}
    principals: dict[str, PrincipalState] = {}
    purposes: dict[str, PurposeState] = {}  # keyed by purpose_key()
    mandates: dict[str, MandateState] = {}
    approvals: dict[str, ApprovalState] = {}  # keyed by op_hash
    bundles: dict[str, PolicyBundle] = {}  # active bundle per tenant

    def apply(self, event: Event) -> bool:
        """Apply one event. Events at or below ``seq`` are ignored (already applied).

        Returns True if the event was applied.
        """
        if event.seq <= self.seq:
            return False
        data = event.data
        if event.type == events.GRANT_ISSUED:
            grant = GrantState.model_validate(data)
            self.grants[grant.grant_id] = grant
        elif event.type == events.GRANT_REVOKED:
            for grant_id in data["grant_ids"]:
                if grant_id in self.grants:
                    self.grants[grant_id].status = "revoked"
        elif event.type == events.DEPLOYMENT_UPDATED:
            deployment = DeploymentState.model_validate(data)
            self.deployments[deployment.deployment_id] = deployment
        elif event.type == events.RUN_UPDATED:
            run = RunState.model_validate(data)
            self.runs[run.run_id] = run
        elif event.type == events.PRINCIPAL_UPDATED:
            principal = PrincipalState.model_validate(data)
            self.principals[principal.principal_id] = principal
        elif event.type == events.PURPOSE_UPDATED:
            purpose = PurposeState.model_validate(data)
            self.purposes[purpose.key] = purpose
        elif event.type == events.MANDATE_UPDATED:
            mandate = MandateState.model_validate(data)
            self.mandates[mandate.mandate_id] = mandate
        elif event.type == events.APPROVAL_GRANTED:
            approval = ApprovalState.model_validate(data)
            self.approvals[approval.op_hash] = approval
        elif event.type == events.POLICY_PAUSED:
            self.bundles.pop(event.tenant, None)
        elif event.type == events.POLICY_ACTIVATED:
            self.bundles[data["tenant"]] = PolicyBundle.model_validate(data["bundle"])
        # Unknown event types are skipped so older boundaries tolerate newer control planes.
        self.seq = event.seq
        return True

    def grant_chain(self, grant_id: str) -> list[GrantState]:
        """Return [grant, parent, ..., root] or reject an incomplete or cyclic chain."""
        chain = []
        seen: set[str] = set()
        current: str | None = grant_id
        while current is not None:
            if current in seen:
                raise ValueError(f"grant chain contains a cycle at {current}")
            seen.add(current)
            grant = self.grants[current]
            chain.append(grant)
            current = grant.parent_id
        return chain

    def chain_problems(self, grant_id: str, now: float | None = None) -> list[str]:
        """Why the grant or any ancestor cannot be used right now (empty list = usable).

        Checks: every grant in the chain is known, active and unexpired; the run
        and deployment of each link are active; the subject (or mandate) is
        active; the purpose version is active.
        """
        now = time.time() if now is None else now
        try:
            chain = self.grant_chain(grant_id)
        except KeyError as exc:
            return [f"unknown grant {exc.args[0]}"]
        except ValueError as exc:
            return [str(exc)]
        problems = []
        tenant = chain[0].tenant
        for grant in chain:
            if grant.tenant != tenant:
                problems.append(f"grant {grant.grant_id} belongs to another tenant")
            if grant.status != "active":
                problems.append(f"grant {grant.grant_id} is {grant.status}")
            if grant.expires_at <= now:
                problems.append(f"grant {grant.grant_id} expired")
            run = self.runs.get(grant.run_id)
            if run is None or run.status != "active" or run.tenant != tenant:
                problems.append(f"run {grant.run_id} is not active")
            elif run.deployment_id != grant.deployment_id:
                problems.append(f"run {grant.run_id} belongs to another deployment")
            deployment = self.deployments.get(grant.deployment_id)
            if deployment is None or deployment.status != "active" or deployment.tenant != tenant:
                problems.append(f"deployment {grant.deployment_id} is not active")
        root = chain[-1]
        if root.mandate_id is not None:
            mandate = self.mandates.get(root.mandate_id)
            if mandate is None or mandate.status != "active" or mandate.tenant != tenant:
                problems.append(f"mandate {root.mandate_id} is not active")
        else:
            principal = self.principals.get(root.subject)
            if principal is None or principal.status != "active" or principal.tenant != tenant:
                problems.append(f"subject {root.subject} is not active")
        purpose = self.purposes.get(purpose_key(tenant, root.purpose, root.purpose_version))
        if purpose is None or purpose.status != "active":
            problems.append(f"purpose {root.purpose}@{root.purpose_version} is not active")
        return problems
