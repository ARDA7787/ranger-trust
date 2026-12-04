"""warpy-control: the control plane.

Registry (agents, versions, deployments, runs), purpose catalog, grant service and
token issuer (RFC 8693 at POST /oauth/token), mandates, recursive revocation with
an outbox, the change stream (SSE) and acknowledgements, SCIM deprovisioning, the
evidence store, and the operator API. See docs/CONTRACTS.md sections 3 and 4.
"""
