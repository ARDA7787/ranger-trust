"""Publish a PolicyBundle to Apache Ranger Admin and detect drift.

``warpy apply`` uses this after a bundle is approved. It talks to Ranger Admin's
public REST API v2 with httpx:

    /service/public/v2/api/servicedef   register agent-tools / agent-data (deploy/ranger/*.json)
    /service/public/v2/api/service      create the service instances of those types
    /service/public/v2/api/policy       create, update and delete policies
    /service/xusers/...                 create the users and groups policies name (Ranger requires them)

warpy only touches policies it owns: those labelled "warpy" and
"warpy-tenant-<tenant>". Policies are matched by name (names come from the
bundle's stable policy IDs), so re-applying the same bundle is a no-op apart
from the version label.

Apply order: update existing policies, then delete stale ones, then create new
ones. Deleting before creating avoids Ranger's "another policy already exists for
matching resource" error when rules are regrouped. The cost is a short window in
which a renamed DENY policy is absent; Ranger plugins poll anyway, so a policy
change is never instant, and warpy's own grants stay the fast revocation path.
"""

import json
import secrets
from importlib.resources import files

import httpx

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, PolicyBundle
from warpy.ranger.ranger_json import WARPY_LABEL, compile_ranger_policies, tenant_label, version_label

API = "/service/public/v2/api"
SERVICEDEF_DIR = files("warpy.ranger").joinpath("service_defs")


class RangerAdminError(RuntimeError):
    """Ranger Admin answered with an error, or could not be reached."""


def _load_servicedefs() -> list[dict]:
    return [json.loads((SERVICEDEF_DIR / f"{name}-servicedef.json").read_text()) for name in (TOOLS_SERVICE, DATA_SERVICE)]


def _normalize(policy: dict) -> dict:
    """The parts of a policy warpy sets, in a form that ignores Ranger's added defaults and IDs."""

    def item(raw: dict) -> dict:
        return {
            "users": raw.get("users") or [],
            "groups": raw.get("groups") or [],
            "roles": raw.get("roles") or [],
            "accesses": [(a["type"], a.get("isAllowed", True)) for a in raw.get("accesses") or []],
            "conditions": [(c["type"], c.get("values") or []) for c in raw.get("conditions") or []],
            "mask": tuple((raw.get("dataMaskInfo") or {}).get(key) for key in ("dataMaskType", "valueExpr")),
            "filter": (raw.get("rowFilterInfo") or {}).get("filterExpr"),
        }

    return {
        "isEnabled": policy.get("isEnabled", True),
        "policyType": policy.get("policyType", 0),
        "resources": {
            key: (value.get("values") or [], bool(value.get("isExcludes")), bool(value.get("isRecursive")))
            for key, value in (policy.get("resources") or {}).items()
        },
        **{
            kind: [item(i) for i in policy.get(kind) or []]
            for kind in ("policyItems", "denyPolicyItems", "dataMaskPolicyItems", "rowFilterPolicyItems")
        },
    }


def _is_managed(policy: dict, tenant: str) -> bool:
    labels = policy.get("policyLabels") or []
    return WARPY_LABEL in labels and (tenant_label(tenant) in labels or policy["name"].startswith("warpy.shared."))


def _resource_key(policy: dict) -> tuple:
    resources = tuple(
        (name, tuple(sorted(set(resource.get("values") or []))),
         bool(resource.get("isExcludes")), bool(resource.get("isRecursive")))
        for name, resource in sorted((policy.get("resources") or {}).items())
    )
    return policy.get("policyType", 0), resources


def _unmanaged_conflicts(service: str, existing: list[dict], wanted: list[dict], tenant: str) -> list[str]:
    names = {policy["name"] for policy in wanted}
    resources = {_resource_key(policy) for policy in wanted}
    return [
        f"{service}/{policy['name']} conflicts with the bundle and is not managed by Warpy"
        for policy in existing
        if not _is_managed(policy, tenant)
        and (policy["name"] in names or _resource_key(policy) in resources)
    ]


class RangerAdmin:
    """Client for one Ranger Admin. ``trino_service`` names the Trino service to manage (None = leave Trino alone)."""

    def __init__(
        self, url: str, username: str, password: str, trino_service: str | None = None,
        timeout: float = 30.0, *, client: httpx.Client | None = None,
    ) -> None:
        self.trino_service = trino_service
        self._url = url.rstrip("/")
        self._auth = (username, password)
        self._http = client if client is not None else httpx.Client(timeout=timeout)
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    # --- HTTP ------------------------------------------------------------------

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            response = self._http.request(method, self._url + API + path, auth=self._auth, headers={"Accept": "application/json"}, **kwargs)
        except httpx.HTTPError as error:
            raise RangerAdminError(f"{method} {path}: Ranger Admin unreachable: {error}") from error
        if response.status_code >= 400 and response.status_code != 404:
            raise RangerAdminError(f"{method} {path}: HTTP {response.status_code}: {response.text[:500]}")
        return response

    def _get_or_none(self, path: str) -> dict | None:
        response = self._request("GET", path)
        return None if response.status_code == 404 else response.json()

    def _must(self, method: str, path: str, **kwargs) -> httpx.Response:
        response = self._request(method, path, **kwargs)
        if response.status_code == 404:
            raise RangerAdminError(f"{method} {path}: HTTP 404: {response.text[:500]}")
        return response

    def _xusers(self, method: str, path: str, **kwargs) -> httpx.Response:
        """Ranger's user/group API lives outside the public v2 API, under /service/xusers."""
        try:
            response = self._http.request(method, self._url + "/service/xusers" + path, auth=self._auth, headers={"Accept": "application/json"}, **kwargs)
        except httpx.HTTPError as error:
            raise RangerAdminError(f"{method} xusers{path}: Ranger Admin unreachable: {error}") from error
        # A missing user or group is "400 DATA_NOT_FOUND" in Ranger 2.9, not 404.
        missing = response.status_code == 404 or (response.status_code == 400 and "DATA_NOT_FOUND" in response.text)
        if response.status_code >= 400 and not (method == "GET" and missing):
            raise RangerAdminError(f"{method} xusers{path}: HTTP {response.status_code}: {response.text[:500]}")
        return response

    # --- service definitions and services ---------------------------------------

    def ensure_service_defs(self) -> list[str]:
        """Register the warpy service definitions that are missing. Returns the names created."""
        created = []
        for servicedef in _load_servicedefs():
            current = self._get_or_none(f"/servicedef/name/{servicedef['name']}")
            if current is None:
                self._must("POST", "/servicedef", json=servicedef)
                created.append(servicedef["name"])
            else:
                wanted_names = [resource["name"] for resource in servicedef["resources"]]
                live_names = [resource["name"] for resource in current.get("resources", [])]
                if live_names != wanted_names or current.get("policyConditions"):
                    self._must("PUT", f"/servicedef/{current['id']}", json={**servicedef, "id": current["id"]})
        return created

    def ensure_services(self) -> list[str]:
        """Create the agent-tools and agent-data (and Trino, if configured) services if missing. Returns names created.

        One service instance per type serves every tenant: the tenant is the top
        resource level, and policy names and labels carry the tenant.
        """
        wanted = [{"name": name, "type": name, "configs": {}} for name in (TOOLS_SERVICE, DATA_SERVICE)]
        if self.trino_service:
            # Ranger's built-in "trino" service type requires these connection configs.
            trino_configs = {
                "username": "trino",
                "jdbc.driverClassName": "io.trino.jdbc.TrinoDriver",
                "jdbc.url": "jdbc:trino://trino:8080",
                # Ranger creates broad default policies unless this service setting disables them.
                "create.default.policy.per.hierarchy": "false",
            }
            wanted.append({"name": self.trino_service, "type": "trino", "configs": trino_configs})
        created = []
        for service in wanted:
            if self._get_or_none(f"/service/name/{service['name']}") is None:
                self._must("POST", "/service", json={**service, "description": "managed by warpy", "isEnabled": True})
                created.append(service["name"])
        return created

    # --- principals --------------------------------------------------------------

    def ensure_principals(self, bundle: PolicyBundle) -> list[str]:
        """Create the users and groups the bundle's policies name. Returns "user:x" / "group:y" created.

        Ranger refuses a policy that names an unknown user or group. warpy is
        the source of persons, mandates and deployments (WARPY_PLAN §4), so it
        registers them here as eligibility principals. Users get a random
        password nobody keeps: they exist to be named in policies, not to log in.
        """
        users: set[str] = set()
        groups: set[str] = set()
        for policies in self._compiled(bundle).values():
            for policy in policies:
                for kind in ("policyItems", "denyPolicyItems", "dataMaskPolicyItems", "rowFilterPolicyItems"):
                    for item in policy.get(kind) or []:
                        users.update(u for u in item.get("users") or [] if u != "{USER}")
                        groups.update(g for g in item.get("groups") or [] if g != "public")
        created = []
        for group in sorted(groups):
            if self._xusers("GET", f"/groups/groupName/{group}").status_code >= 400:
                self._xusers("POST", "/secure/groups", json={"name": group, "description": "managed by warpy"})
                created.append(f"group:{group}")
        for user in sorted(users):
            if self._xusers("GET", f"/users/userName/{user}").status_code >= 400:
                body = {
                    "name": user,
                    "firstName": user,
                    "password": "Wp1-" + secrets.token_urlsafe(24),
                    "userRoleList": ["ROLE_USER"],
                    "groupNameList": [],
                    "status": 1,
                    "isVisible": 1,
                    "description": "managed by warpy",
                }
                self._xusers("POST", "/secure/users", json=body)
                created.append(f"user:{user}")
        return created

    # --- policies ----------------------------------------------------------------

    def _services(self) -> list[str]:
        return [TOOLS_SERVICE, DATA_SERVICE] + ([self.trino_service] if self.trino_service else [])

    def _compiled(self, bundle: PolicyBundle) -> dict[str, list[dict]]:
        compiled = compile_ranger_policies(bundle, trino_service=self.trino_service or "trino")
        return {service: compiled[service] for service in self._services()}

    def policies(self, service: str) -> list[dict]:
        """All policies in a Ranger service."""
        response = self._must("GET", f"/service/{service}/policy", params={"pageSize": 10000})
        return response.json()

    def _managed(self, service: str, tenant: str) -> dict[str, dict]:
        """warpy's policies for one tenant in one service, by name."""
        return {
            p["name"]: p
            for p in self.policies(service)
            if _is_managed(p, tenant)
        }

    def apply(self, bundle: PolicyBundle) -> dict[str, list[str]]:
        """Make Ranger hold exactly this bundle's policies for its tenant.

        Returns {"created": [...], "updated": [...], "deleted": [...]} as "service/name".
        """
        self.ensure_service_defs()
        self.ensure_services()
        self.ensure_principals(bundle)
        summary: dict[str, list[str]] = {"created": [], "updated": [], "deleted": []}
        compiled = self._compiled(bundle)
        policies = {service: self.policies(service) for service in compiled}
        for service, wanted in compiled.items():
            conflicts = _unmanaged_conflicts(service, policies[service], wanted, bundle.tenant)
            if conflicts:
                raise RangerAdminError("; ".join(conflicts))
        for service, wanted in compiled.items():
            existing = {p["name"]: p for p in policies[service]}
            managed = {name: policy for name, policy in existing.items() if _is_managed(policy, bundle.tenant)}
            wanted_names = {p["name"] for p in wanted}
            to_create = []
            for policy in wanted:
                current = existing.get(policy["name"])
                if current is None:
                    to_create.append(policy)
                    continue
                if _normalize(current) != _normalize(policy) or current.get("policyLabels") != policy["policyLabels"]:
                    self._must("PUT", f"/policy/{current['id']}", json={**policy, "id": current["id"]})
                    summary["updated"].append(f"{service}/{policy['name']}")
            for name, policy in managed.items():
                if name not in wanted_names:
                    self._must("DELETE", f"/policy/{policy['id']}")
                    summary["deleted"].append(f"{service}/{name}")
            for policy in to_create:
                self._must("POST", "/policy", json=policy)
                summary["created"].append(f"{service}/{policy['name']}")
        return summary

    def drift(self, bundle: PolicyBundle) -> list[str]:
        """Differences between what Ranger holds and this bundle. Empty list = in sync."""
        problems = []
        for service, wanted in self._compiled(bundle).items():
            existing = self.policies(service)
            problems.extend(_unmanaged_conflicts(service, existing, wanted, bundle.tenant))
            live = {policy["name"]: policy for policy in existing if _is_managed(policy, bundle.tenant)}
            for policy in wanted:
                name = policy["name"]
                current = live.get(name)
                if current is None:
                    problems.append(f"{service}/{name}: missing in Ranger")
                    continue
                if version_label(bundle.version) in policy["policyLabels"] and version_label(bundle.version) not in (current.get("policyLabels") or []):
                    labels = [label for label in current.get("policyLabels") or [] if label.startswith("warpy-version-")]
                    problems.append(f"{service}/{name}: labelled {labels}, expected {version_label(bundle.version)}")
                expected, actual = _normalize(policy), _normalize(current)
                for field in expected:
                    if expected[field] != actual[field]:
                        problems.append(f"{service}/{name}: {field} differs from the bundle")
            for name in live:
                if name not in {p["name"] for p in wanted}:
                    problems.append(f"{service}/{name}: in Ranger but not in the bundle")
        return problems

    def policy_versions(self, bundle: PolicyBundle) -> dict[str, int]:
        """Return the exact Ranger policy revisions that match this bundle.

        The PDP reports a policy's own revision, not the service version. Refuse
        activation if Admin does not provide identifiers and revisions we can compare.
        """
        problems = self.drift(bundle)
        if problems:
            raise RangerAdminError("Ranger policy drift: " + ", ".join(problems))
        versions: dict[str, int] = {}
        for service, policies in self._compiled(bundle).items():
            current = self._managed(service, bundle.tenant)
            for policy in policies:
                live = current.get(policy["name"])
                if live is None or _normalize(live) != _normalize(policy) or live.get("policyLabels") != policy["policyLabels"]:
                    raise RangerAdminError(f"{service}/{policy['name']} changed during policy verification")
                policy_id, version = live.get("id"), live.get("version")
                if type(policy_id) is not int or type(version) is not int or policy_id < 0 or version < 0:
                    raise RangerAdminError(f"{service}/{policy['name']} has no valid policy ID and revision")
                versions[str(policy_id)] = version
        return versions
