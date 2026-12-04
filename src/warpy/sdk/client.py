"""GovernedRun: one agent run working under one warpy grant.

Why this exists: instead of one shared technical credential, every task an agent
does gets its own revocable grant. The run exchanges proof of *who asked* (a task
assertion from a trusted business system, or a mandate for unattended work) plus
proof of *which deployment is acting* (an actor assertion signed with the
deployment's key) for a grant token, then presents that token at the tool gateway
on every call. The gateway re-checks the grant on every call, so a revoked grant
stops the run at its next tool call, queued or not.

The three-line wrap::

    run = GovernedRun.start(control_url, gateway_url, "acme", "dep-claims-assistant",
                            deployment_key_pem, task_assertion)
    claim = run.call_tool("claims/get_claim", {"case_id": "C-184"})
    run.finish()

Delegating to a specialist gives the child its own, narrower grant::

    specialist = run.delegate("dep-doc-specialist", specialist_key_pem,
                              scope={"tools": ["claims/read_documents"], "resources": ["case:C-184"],
                                     "recipients": ["agent"]})

Protocols: RFC 8693 token exchange at ``{control}/oauth/token`` (CONTRACTS §3) and
MCP JSON-RPC ``tools/call`` at ``{gateway}/mcp/{server}`` (CONTRACTS §5).
"""

import time

import httpx

from warpy.core import ids
from warpy.core.claims import ActorAssertion
from warpy.core.scope import Scope
from warpy.core.tokens import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_GRANT,
    TOKEN_TYPE_JWT,
    TOKEN_TYPE_MANDATE,
    TOKEN_TYPE_TASK_ASSERTION,
    TYP_ACTOR,
    sign_jwt,
    unverified_claims,
)

# JSON-RPC error code the gateway uses for "warpy denied this call" (CONTRACTS §5).
DENIED_CODE = -32003
# Actor assertions are single-use (control rejects a reused jti), so keep them short.
ACTOR_ASSERTION_SECONDS = 120
HTTP_TIMEOUT_SECONDS = 40.0  # longer than the gateway's 30 s upstream timeout


class GrantRequestFailed(Exception):
    """warpy-control refused the token exchange (e.g. invalid_grant, invalid_scope)."""

    def __init__(self, error: str, description: str, status_code: int) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status_code = status_code


class ToolError(Exception):
    """The tool call failed for a reason other than a warpy deny (transport, upstream, tool error)."""


class ToolDenied(ToolError):
    """warpy denied the call. ``reason`` is one of the stable reason codes (CONTRACTS §8).

    ``op_hash`` is set for ``approval_required``: an approver approves exactly that
    hash (``POST /v1/approvals``), then the same call can be retried.
    """

    def __init__(self, reason: str, operation_id: str | None, op_hash: str | None, detail: str) -> None:
        super().__init__(f"warpy denied: {reason}" + (f" ({detail})" if detail else ""))
        self.reason = reason
        self.operation_id = operation_id
        self.op_hash = op_hash
        self.detail = detail


def actor_assertion(deployment_id: str, tenant: str, key_pem: str) -> str:
    """Sign a fresh ActorAssertion (private_key_jwt) proving we are ``deployment_id``.

    The key ID is the deployment ID, matching the JWK registered with the deployment.
    """
    now = int(time.time())
    claims = ActorAssertion(
        iss=deployment_id,
        sub=deployment_id,
        tenant=tenant,
        iat=now,
        exp=now + ACTOR_ASSERTION_SECONDS,
        jti=ids.new_id(ids.TOKEN),
    )
    return sign_jwt(claims.model_dump(exclude_none=True), key_pem, kid=deployment_id, typ=TYP_ACTOR)


def _scope_json(scope: Scope | dict | None) -> str | None:
    if scope is None:
        return None
    return Scope.model_validate(scope).model_dump_json()


class GovernedRun:
    """A run of one deployment, holding exactly one grant.

    Create it with ``start`` (a person's task), ``start_mandate`` (unattended work)
    or ``delegate`` (a child of another run). Not thread-safe; use one per task.
    """

    def __init__(
        self,
        control_url: str,
        gateway_url: str,
        tenant: str,
        deployment_id: str,
        deployment_key_pem: str,
        token_response: dict,
        http: httpx.Client,
        parent: "GovernedRun | None" = None,
    ) -> None:
        self.control_url = control_url.rstrip("/")
        self.gateway_url = gateway_url.rstrip("/")
        self.tenant = tenant
        self.deployment_id = deployment_id
        self.parent = parent
        self._key_pem = deployment_key_pem
        self._http = http
        self._token = token_response["access_token"]
        self._grant_id = token_response["grant_id"]
        self._run_id = token_response["run_id"]
        # Read (not verify) our own token: the gateway verifies it; we only need exp.
        self._claims = unverified_claims(self._token)
        self._request_id = 0

    # ----- creating runs -------------------------------------------------

    @classmethod
    def start(
        cls,
        control_url: str,
        gateway_url: str,
        tenant: str,
        deployment_id: str,
        deployment_key_pem: str,
        task_assertion: str,
        scope: Scope | dict | None = None,
        http: httpx.Client | None = None,
    ) -> "GovernedRun":
        """Start a run for a person's task: exchange the business system's task assertion.

        ``scope`` (optional) asks for LESS than the task entitles; never more.
        """
        http = http or httpx.Client(timeout=HTTP_TIMEOUT_SECONDS)
        response = _exchange(
            http, control_url, task_assertion, TOKEN_TYPE_TASK_ASSERTION,
            actor_assertion(deployment_id, tenant, deployment_key_pem), scope,
        )
        return cls(control_url, gateway_url, tenant, deployment_id, deployment_key_pem, response, http)

    @classmethod
    def start_mandate(
        cls,
        control_url: str,
        gateway_url: str,
        tenant: str,
        deployment_id: str,
        deployment_key_pem: str,
        mandate_id: str,
        scope: Scope | dict | None = None,
        http: httpx.Client | None = None,
    ) -> "GovernedRun":
        """Start an unattended run under a sponsor-approved mandate (e.g. a nightly job)."""
        http = http or httpx.Client(timeout=HTTP_TIMEOUT_SECONDS)
        response = _exchange(
            http, control_url, mandate_id, TOKEN_TYPE_MANDATE,
            actor_assertion(deployment_id, tenant, deployment_key_pem), scope,
        )
        return cls(control_url, gateway_url, tenant, deployment_id, deployment_key_pem, response, http)

    def delegate(self, deployment_id: str, key_pem: str, scope: Scope | dict | None = None) -> "GovernedRun":
        """Start a child run on another deployment with a narrowed child grant.

        Our grant token is the subject; the child's own actor assertion proves which
        deployment will hold the child grant. Revoking our grant revokes the child too.
        """
        response = _exchange(
            self._http, self.control_url, self._token, TOKEN_TYPE_GRANT,
            actor_assertion(deployment_id, self.tenant, key_pem), scope,
        )
        return GovernedRun(
            self.control_url, self.gateway_url, self.tenant, deployment_id, key_pem, response, self._http, parent=self
        )

    # ----- using the grant -----------------------------------------------

    @property
    def grant_id(self) -> str:
        return self._grant_id

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def token(self) -> str:
        """The grant token. Never log it; log ``grant_id`` instead."""
        return self._token

    @property
    def expires_at(self) -> int:
        """Unix time the grant expires."""
        return int(self._claims["exp"])

    @property
    def subject(self) -> str:
        """Who the run acts for: a principal ID, or ``mandate:<id>``."""
        return self._claims["sub"]

    def call_tool(self, tool: str, args: dict, operation_id: str | None = None) -> dict:
        """Call ``"server/tool"`` through the gateway and return the MCP result.

        ``operation_id`` doubles as the idempotency key: pass the same one when
        retrying an uncertain call. If omitted, a new one is generated.
        Raises ToolDenied when warpy (or the data boundary behind the tool) denies,
        ToolError on any other failure.
        """
        server, _, name = tool.partition("/")
        if not server or not name:
            raise ValueError(f"tool must look like 'server/tool', got {tool!r}")
        operation_id = operation_id or ids.new_id(ids.OPERATION)
        params = {"name": name, "arguments": args, "_meta": {"warpy/operation_id": operation_id}}
        result = self._rpc(server, "tools/call", params)
        _raise_if_tool_error(result, operation_id)
        return result

    def list_tools(self, server: str) -> list[dict]:
        """The tools of ``server`` this grant can see (MCP ``tools/list``)."""
        return self._rpc(server, "tools/list", {}).get("tools", [])

    def report(self, event_type: str, detail: dict | None = None) -> None:
        """Send a runtime event (``started|finished|resumed|checkpoint``) to warpy-control."""
        response = self._http.post(
            f"{self.control_url}/v1/runtime-events",
            json={"run_id": self._run_id, "type": event_type, "detail": detail or {}},
            headers={"Authorization": f"Bearer {actor_assertion(self.deployment_id, self.tenant, self._key_pem)}"},
        )
        if response.status_code >= 400:
            raise ToolError(f"runtime event {event_type!r} rejected: {response.status_code} {response.text}")

    def finish(self) -> None:
        """Tell warpy-control this run is done, so it stops counting as active."""
        self.report("finished")

    def _rpc(self, server: str, method: str, params: dict) -> dict:
        self._request_id += 1
        body = {"jsonrpc": "2.0", "id": self._request_id, "method": method, "params": params}
        try:
            response = self._http.post(
                f"{self.gateway_url}/mcp/{server}", json=body, headers={"Authorization": f"Bearer {self._token}"}
            )
        except httpx.HTTPError as exc:
            raise ToolError(f"gateway unreachable: {exc}") from exc
        try:
            payload = response.json()
        except ValueError as exc:
            raise ToolError(f"gateway returned {response.status_code} with a non-JSON body") from exc
        error = payload.get("error") if isinstance(payload, dict) else None
        if error:
            data = error.get("data") or {}
            if error.get("code") == DENIED_CODE:
                raise ToolDenied(
                    data.get("reason", "unknown"), data.get("operation_id"), data.get("op_hash"), data.get("detail", "")
                )
            raise ToolError(f"{method} failed: {error.get('code')} {error.get('message')}")
        if response.status_code >= 400 or "result" not in payload:
            raise ToolError(f"gateway returned {response.status_code}: {response.text[:200]}")
        return payload["result"]


def _raise_if_tool_error(result: dict, operation_id: str) -> None:
    """Turn an MCP ``isError`` result into an exception.

    A data-boundary deny behind an allowed tool comes back as an error result whose
    structuredContent carries the warpy reason; we raise ToolDenied for it so callers
    handle tool and data denies the same way.
    """
    if not result.get("isError"):
        return
    content = result.get("structuredContent") or {}
    text = " ".join(part.get("text", "") for part in result.get("content", []) if isinstance(part, dict))
    if content.get("error") == "denied" and content.get("reason"):
        raise ToolDenied(content["reason"], operation_id, None, content.get("detail", text))
    raise ToolError(text or "tool returned an error")


def _exchange(
    http: httpx.Client,
    control_url: str,
    subject_token: str,
    subject_token_type: str,
    actor_token: str,
    scope: Scope | dict | None,
) -> dict:
    """RFC 8693 token exchange at warpy-control. Returns the token response."""
    form = {
        "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
        "subject_token": subject_token,
        "subject_token_type": subject_token_type,
        "actor_token": actor_token,
        "actor_token_type": TOKEN_TYPE_JWT,
    }
    scope_json = _scope_json(scope)
    if scope_json is not None:
        form["scope"] = scope_json
    try:
        response = http.post(f"{control_url.rstrip('/')}/oauth/token", data=form)
    except httpx.HTTPError as exc:
        raise GrantRequestFailed("unavailable", f"warpy-control unreachable: {exc}", 0) from exc
    if response.status_code != 200:
        try:
            body = response.json()
        except ValueError:
            body = {}
        raise GrantRequestFailed(
            body.get("error", "error"), body.get("error_description", response.text[:200]), response.status_code
        )
    return response.json()
