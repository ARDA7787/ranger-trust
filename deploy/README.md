# warpy deployment files

You don't need Docker for the default local stack: `warpy up` runs everything in one Python
process and uses the local policy evaluator (ADR 001). This directory holds the optional
Apache Ranger / Trino / Keycloak stack and the Ranger service definitions.

| Path | What it is |
|---|---|
| `ranger/agent-tools-servicedef.json` | Ranger service definition: resources `tenant > server > tool`, access `invoke`, `delegate`, conditions `purposes`, `deployments`, `recipients`, `target_deployment` (all `RangerSimpleMatcher`) |
| `ranger/agent-data-servicedef.json` | Ranger service definition: resources `tenant > dataset`, access `select`, conditions `purposes`, `deployments`, `recipients` |
| `compose/docker-compose.yml` | The stack, with profiles `tools-only`, `full` and `pdp` |
| `compose/ranger/` | Ranger Admin install template, a no-op for upstream's demo-service script, PDP config |
| `compose/trino/` | Trino's Ranger access control config and the `claims` / `warpy` catalogs |
| `compose/keycloak/acme-realm.json` | Realm `acme` with `maya`, `dev` (group `claims-adjusters`) and `sam` (`claims-quality`) |

## Profiles

```bash
# Postgres for warpy, Ranger Admin and its database (about 3 GB of RAM)
docker compose -f deploy/compose/docker-compose.yml --profile tools-only up -d

# Adds Trino with the Ranger plugin, and Keycloak (6 to 8 GB)
docker compose -f deploy/compose/docker-compose.yml --profile full up -d

# Ranger PDP: build the image first (see below), then add --profile pdp to either command
```

| Service | URL | Login (local dev defaults only) |
|---|---|---|
| Ranger Admin | http://localhost:6080 | `admin` / `rangerR0cks!` |
| warpy Postgres | `localhost:5433`, databases `warpy`, `claims` | `warpy` / `warpy-dev` |
| Trino | http://localhost:8090 | any user name (no authentication yet, see ADR 006) |
| Keycloak | http://localhost:8180 | `admin` / `admin-dev`; realm users `maya` / `maya-dev`, `dev` / `dev-dev`, `sam` / `sam-dev` |
| Ranger PDP | http://localhost:6500 | `X-Forwarded-User` header |

Ranger Admin's first start runs its database setup, which takes 2 to 5 minutes. Wait until
`docker compose ... ps` reports `ranger` as healthy.

## Publishing a bundle to Ranger

```python
from warpy.ranger.admin import RangerAdmin
from warpy.ranger.compiler import compile_bundle, load_governance

bundle = compile_bundle(load_governance("src/warpy/reference/claims/governance.yaml"))
admin = RangerAdmin("http://localhost:6080", "admin", "rangerR0cks!")  # trino_service="trino" with --profile full
print(admin.apply(bundle))   # registers service defs, services, users/groups; creates/updates/deletes policies
print(admin.drift(bundle))   # [] when Ranger matches the bundle
```

`apply` touches only policies labelled `warpy` + `warpy-tenant-<tenant>`. Every policy also
carries `warpy-version-<bundle version>` so you can check which version is active.

To test against the running stack: `uv run pytest tests/ranger -m docker`. The test skips
itself when Ranger is not reachable; set `WARPY_RANGER_URL` to point it elsewhere.

## Image versions (checked 2026-12-04 with `docker manifest inspect` and the Docker Hub tag API)

| Image | Pinned tag | Notes |
|---|---|---|
| `postgres` | `17.2` | warpy state + claims data |
| `apache/ranger` | `2.9.0` | Ranger Admin. Configured by env vars `POSTGRES_PASSWORD`, `RANGER_DB_USER`, `RANGER_DB_PASSWORD`, which the image's start script appends to its install template |
| `apache/ranger-db` | `2.9.0` | Postgres 13 for Ranger. Its init script needs `RANGER_DB_USER` / `RANGER_DB_PASSWORD` and `POSTGRES_PASSWORD`, which the image does not set |
| `trinodb/trino` | `476` | Has built-in Ranger access control (`access-control.name=ranger`) |
| `quay.io/keycloak/keycloak` | `26.4.0` | `start-dev --import-realm` |
| Ranger PDP | none published | `apache/ranger-pdp` exists on Docker Hub but has no tags. Build it yourself (below) |

## Building the Ranger PDP image

The PDP ships in the Ranger 2.9.0 source release but has no published image. To build it
from the official release tag with upstream's own Dockerfile:

```bash
git clone --depth 1 --branch release-ranger-2.9.0 https://github.com/apache/ranger.git
cd ranger
# 1. Build the distribution tarballs (Maven + JDK 8 or 11; or use upstream's build container:
#    docker compose -f dev-support/ranger-docker/docker-compose.ranger-build.yml up)
mvn -Pall -DskipTests=true clean package
cp target/ranger-2.9.0-pdp.tar.gz dev-support/ranger-docker/dist/
# 2. Build the image from upstream's Dockerfile, tagged the way our compose file expects
cd dev-support/ranger-docker
docker build -f Dockerfile.ranger-pdp \
  --build-arg RANGER_BASE_IMAGE=apache/ranger-base \
  --build-arg RANGER_BASE_VERSION=20260123-2-8 \
  --build-arg PDP_VERSION=2.9.0 \
  -t warpy/ranger-pdp:2.9.0 .
```

Then run `docker compose -f deploy/compose/docker-compose.yml --profile tools-only --profile pdp up -d`.
Our `compose/ranger/ranger-pdp-site.xml` turns off Kerberos, JWT and Solr audit, and lets
user `warpy` make requests on behalf of others for `agent-tools` / `agent-data`. **We have not
built or run the PDP**, so this config is unverified (see "Not verified" below).

## What was verified against real images

- `docker compose config` is valid for every profile.
- `tools-only` comes up healthy: Ranger Admin 2.9.0 on `apache/ranger-db:2.9.0`.
- Against that Ranger Admin, `tests/ranger/test_ranger_docker.py` passes:
  - registering both service definitions, as shipped;
  - creating the services, users and groups;
  - applying the compiled reference bundle, including merged policies, deny items, `RangerSimpleMatcher` conditions and the Trino row-filter and mask policies (on a `trino`-type service);
  - re-applying a regrouped bundle (delete, then create);
  - `drift() == []` after each apply.
- Two things we learned from real Ranger: a policy may only name users and groups that already exist in Ranger (so `apply` registers them first), and policies with identical resources must be merged into one policy.

## Not verified yet

- **Ranger PDP** (no image): whether it reads warpy's request context (`additionalInfo`) into the condition evaluators, and the `authorizeMulti` wire format the enforce agent's `RangerPdpEngine` uses.
- **Trino + Ranger enforcement** (`full` profile): whether the plugin downloads and enforces the compiled row filters and masks; the operation-scoped principal; the `warpy.public.read_bindings` table. That is spike S2 / ADR 006.
- **Keycloak realm import** beyond `docker compose config`.
- Default policies: Ranger 2.9 created none for `agent-tools` / `agent-data`. For a new
  `trino` service it created 13 "all - ..." policies that grant the user `trino` (the service's
  configured user) full access. warpy leaves policies without its label alone and `drift()`
  does not report them, so a read principal must never be `trino`. Review these in the Ranger UI.
