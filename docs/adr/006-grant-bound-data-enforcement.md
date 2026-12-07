# ADR 006: Native Ranger enforcement in Trino

Status: accepted. Live qualification is pending.

The Warpy data service checks the operation credential, grant and ancestors,
request, and standing data permission, then records its decision. It inserts a
binding for the one read and signs a short-lived Trino JWT. The JWT subject is
the read principal, with a tenant, purpose, and opaque read ID. Trino's JWT
authentication and self-impersonation policy carry that principal to its Ranger plugin.

Ranger restricts the binding through the signed session identity, expiry, and
revocation timestamp. The data row filter additionally requires the tenant and
dataset to match. Ranger's native policy applies purpose masks at query execution.
The only identities allowed to read the synthetic policy probe table carry the
reserved probe purpose. Warpy uses a native mask on the probe's marker to verify
the active data policy revision.

The database credential behind Trino has read-only grants on the enumerated tables
and fields. The data credential and JDBC connection are internal to the protected
path. The data boundary records the Trino query identifier as the target receipt.

Qualification must establish exact per-grant row and field isolation, current
policy activation, continued reads under unrelated grants, denial after revocation,
and failure closed when the coordinator or its policy authority cannot prove
current state.
