# Ranger reference deployment

Warpy uses the Ranger PDP for standing authorization. Trino runs the native Ranger
plugin and applies the deployed data policies. Warpy checks its live grant and
writes the decision record before giving a read token to Trino.

## Prepare the services

Build the PDP with Apache Ranger's signed 2.9.0 binary and pinned image recipe.
Compose pins Trino to 484, whose Ranger 2.9 client uses the authenticated
policy download endpoints when credentials are configured. Its client matches
the Ranger Admin and PDP release.

```sh
sh deploy/build-ranger-pdp.sh
docker compose -f deploy/compose/docker-compose.yml --profile full --profile pdp config
```

Before starting the `full` profile, provide the files below. These directories
are ignored by Git.

| Path under `deploy/compose/trino` | Contents |
|---|---|
| `identity/public.pem` | Public key corresponding to the dedicated Warpy data service signing key |
| `tls/ca.pem` | PEM certificate authority trusted by the Trino coordinator and the data client. For the self-signed fixture, use the certificate from `trino.pem`. |
| `tls/trino.pem` | TLS certificate followed by its private key in PEM format. Include `localhost` in the certificate SAN for the loopback compose endpoint. |

```sh
docker compose -f deploy/compose/docker-compose.yml --profile full --profile pdp up -d
```

- Ranger Admin listens on loopback port 6080. Its first start runs database setup.
  The Trino policy download uses the isolated compose Admin credentials.
  Use a dedicated authenticated policy downloader with deployment-managed
  credentials in a shared environment.
- The local PDP listens on loopback port 6500. Isolated development callers use
  `X-Forwarded-User: warpy`. Configure authenticated PDP access for a shared deployment.
- Trino listens at `https://localhost:8090`. The data client needs the certificate
  or issuing CA to verify TLS. The JWT issuer and audience are both `warpy-trino`.
  The principal is the JWT subject in the form `warpy:<tenant>:<purpose>:<read-id>`.
- Keycloak listens on port 8180. The checked-in realm and compose database credentials
  are for the local qualification environment.

## Prepare the claims data

Compose creates the tenant schema `claims.acme` and one
`warpy_policy_probe(marker)` row. The `trino_reader` PostgreSQL role is read-only.
When the claims application has created its tables, grant access to only the
approved columns in each dataset and the six columns used by the row predicate:

```sql
GRANT SELECT (read_principal, tenant, dataset, resource_key, expires_at, revoked_at)
ON public.read_bindings TO trino_reader;
```

Run this grant in the `warpy` database. The native Ranger policy scopes the binding
read to the signed Trino identity and active lease. The same query applies the
Ranger policy to the claims row and its fields. The Warpy data boundary is the
only service that needs access to Trino or its read credentials.

## Verify a loaded revision

Warpy registers the packaged `agent-tools` and `agent-data` service definitions
and publishes policies to Ranger Admin. Use `RangerAdmin(..., trino_service="trino")`
when publishing the full profile. Newly provisioned Trino services suppress
Ranger's permissive default policies. Existing unmanaged policies are preserved.
An exact policy conflict stops publication and identifies the conflicting policy.
Each managed policy revision is recorded for PDP verification. The Trino data boundary must verify that the native Ranger plugin
returns the active bundle version from its isolated marker query. A marker without
the policy mask is deliberately different from every normal bundle revision.

A green GitHub Actions contract run establishes the Python integration against the
documented request and response contracts. Hardware qualification establishes
actual Ranger and Trino behavior. It includes read identity, backend rows and
masks, refresh and rollback, receipts, and revocation under load and partition.

[Ranger image recipe](https://apache.googlesource.com/ranger-tools/%2Bshow/18d200c2907401cc666e8dd5e22d4c87b815285c/release/README-pdp.md)
