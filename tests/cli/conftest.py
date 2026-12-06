"""Offline test harness for the CLI: a fake warpy-control with canned responses.

The fake is a tiny FastAPI app with one catch-all route. Tests register the
response for a (method, path) pair and afterwards inspect the recorded requests.
``warpy.cli.client.new_http_client`` is patched to return a FastAPI TestClient
for this app, so every HTTP call the CLI makes (control API and cutover probes)
stays in-process: no ports, no network.
"""

import json
from dataclasses import dataclass, field
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from warpy.cli import client as client_module
from warpy.cli.main import app


@dataclass
class RecordedRequest:
    method: str
    path: str
    query: dict[str, str]
    body: Any
    headers: dict[str, str]


@dataclass
class FakeControl:
    responses: dict[tuple[str, str], tuple[int, Any]] = field(default_factory=dict)
    requests: list[RecordedRequest] = field(default_factory=list)

    def respond(self, method: str, path: str, body: Any, status: int = 200) -> None:
        self.responses[(method, path)] = (status, body)

    def last(self, method: str, path: str) -> RecordedRequest:
        matching = [r for r in self.requests if r.method == method and r.path == path]
        assert matching, f"no {method} {path} request was made; got {[(r.method, r.path) for r in self.requests]}"
        return matching[-1]


def build_app(fake: FakeControl) -> FastAPI:
    fake_app = FastAPI()

    @fake_app.api_route("/{path:path}", methods=["GET", "POST", "PATCH"])
    async def catch_all(path: str, request: Request) -> JSONResponse:
        raw = await request.body()
        fake.requests.append(
            RecordedRequest(
                method=request.method,
                path="/" + path,
                query=dict(request.query_params),
                body=json.loads(raw) if raw else None,
                headers=dict(request.headers),
            )
        )
        status, body = fake.responses.get((request.method, "/" + path), (404, {"detail": "Not Found"}))
        return JSONResponse(body, status_code=status)

    return fake_app


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeControl:
    """A fresh fake control; every CLI HTTP call goes to it."""
    fake_control = FakeControl()
    fake_app = build_app(fake_control)
    monkeypatch.setattr(client_module, "new_http_client", lambda base_url: TestClient(fake_app, base_url=base_url))
    # Make sure the developer's shell environment does not leak into tests.
    for name in ("WARPY_TOKEN", "WARPY_CONTROL_URL", "WARPY_TENANT", "WARPY_LEGACY_KEY"):
        monkeypatch.delenv(name, raising=False)
    return fake_control


@pytest.fixture
def run_cli():
    """Invoke the warpy CLI in-process; returns Click's Result (exit_code, stdout, stderr)."""
    runner = CliRunner()

    def invoke(*args: str):
        return runner.invoke(app, list(args))

    return invoke
