"""A small HTTP client for the warpy-control REST API (docs/CONTRACTS.md §4).

Why this exists: every CLI command talks to control the same way (bearer token,
JSON in and out), and every failure should look the same to an operator: the
HTTP status, the server's own error detail, and a non-zero exit. Putting that in
one place keeps the command modules short.

On failure the client calls ``output.fail`` (message to stderr, exit code 1), so
commands never need try/except and never show a Python traceback.
"""

import json
from dataclasses import dataclass
from typing import Any

import httpx
import typer

from warpy.cli.output import fail

DEFAULT_CONTROL_URL = "http://127.0.0.1:8700"
DEFAULT_TENANT = "acme"

# Local dev operator tokens (CONTRACTS §2). Used only when the operator did not
# pass --token / WARPY_TOKEN, so each command acts with the least role it needs.
DEV_TOKENS = {
    "viewer": "dev-viewer",
    "author": "dev-author",
    "approver": "dev-approver",
    "responder": "dev-responder",
}

REQUEST_TIMEOUT_SECONDS = 10.0


def new_http_client(base_url: str) -> httpx.Client:
    """Create the httpx client used for every request.

    Tests replace this function with one that returns a FastAPI TestClient, so
    the whole CLI runs offline against a fake control plane.
    """
    return httpx.Client(base_url=base_url, timeout=REQUEST_TIMEOUT_SECONDS)


@dataclass
class CliSettings:
    """Global options, set once by the root callback and read by every command."""

    control_url: str = DEFAULT_CONTROL_URL
    token: str | None = None  # explicit operator token; None = dev token per role
    tenant: str = DEFAULT_TENANT
    json_output: bool = False

    def client(self, role: str = "viewer") -> "ControlClient":
        """Client authenticated with the explicit token, else the dev token for ``role``."""
        token = self.token or DEV_TOKENS[role]
        return ControlClient(self.control_url, token, role=role)


def get_settings(ctx: typer.Context) -> CliSettings:
    """The CliSettings the root callback stored on the context (defaults if none)."""
    settings = ctx.find_object(CliSettings)
    return settings if settings is not None else CliSettings()


def error_detail(response: httpx.Response) -> str:
    """Pull the most useful error text out of a control error response."""
    try:
        body = response.json()
    except ValueError:
        return response.text.strip()[:500] or response.reason_phrase
    if isinstance(body, dict):
        # FastAPI uses "detail"; the token endpoint uses OAuth's "error_description".
        for key in ("detail", "error_description", "error", "message"):
            if body.get(key):
                value = body[key]
                return value if isinstance(value, str) else json.dumps(value)
    return json.dumps(body)[:500]


class ControlClient:
    """Thin wrapper over httpx that turns every failure into a readable error and exit code 1."""

    def __init__(self, base_url: str, token: str, role: str = "viewer", http: httpx.Client | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.role = role
        self._token = token  # never printed: AGENTS.md §7
        self._http = http or new_http_client(self.base_url)

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """GET ``path`` and return the decoded JSON body."""
        return self._send("GET", path, params=params)

    def get_or_none(self, path: str, params: dict[str, Any] | None = None) -> Any | None:
        """Like ``get``, but return None on 404 (e.g. "no active bundle yet")."""
        return self._send("GET", path, params=params, allow_404=True)

    def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        """POST a JSON body to ``path`` and return the decoded JSON body."""
        return self._send("POST", path, body=body if body is not None else {})

    def _send(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> Any:
        # Drop unset filters so "--subject" left out does not become "subject=None".
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}
        headers = {"Authorization": f"Bearer {self._token}"}
        try:
            response = self._http.request(method, path, params=clean_params, json=body, headers=headers)
        except httpx.HTTPError as exc:
            fail(
                f"cannot reach warpy-control at {self.base_url} ({exc.__class__.__name__}: {exc}). "
                "Is it running? Start it with `warpy up` or set --control-url / WARPY_CONTROL_URL."
            )
        if allow_404 and response.status_code == 404:
            return None
        if response.status_code >= 400:
            message = f"{method} {path} failed: HTTP {response.status_code}: {error_detail(response)}"
            if response.status_code in (401, 403):
                message += f"\n(this command acts as role '{self.role}'; check --token / WARPY_TOKEN)"
            fail(message)
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            fail(f"{method} {path}: control returned a non-JSON response")
