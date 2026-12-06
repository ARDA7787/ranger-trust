# ADR 001: Apache Ranger standing authorization

Status: accepted. Live qualification is pending.

Ranger Admin holds standing tool and dataset policies. Warpy's gateway and
control plane ask the Ranger 2.9 PDP about the actual subject and deployment.
Warpy checks the purpose, operation scope, approvals, and revocation independently
because they are bound to its grants.

Warpy compiles the tenant, tool or dataset, and verified operation context into
a Ranger resource hierarchy. The built-in Ranger matcher enforces that resource
hierarchy. The client matches the PDP response to its request and checks the
returned policy ID and revision against the active Warpy bundle. Clean Admin drift
plus loaded-policy probes establish which policy revision is serving requests.

The PDP is required on runtime paths. Test fixtures can supply HTTP responses
for the wire contract. Failure to obtain a current Ranger verdict denies the action.
