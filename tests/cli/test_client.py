"""ControlClient and global options: auth headers, role tokens, error messages and exit codes."""

import httpx


def test_reads_use_dev_viewer_token_and_tenant(fake, run_cli):
    fake.respond("GET", "/v1/grants", [])
    result = run_cli("grant", "ls", "--subject", "maya")
    assert result.exit_code == 0, result.output
    request = fake.last("GET", "/v1/grants")
    assert request.headers["authorization"] == "Bearer dev-viewer"
    assert request.query == {"tenant": "acme", "subject": "maya"}  # unset filters are not sent


def test_writes_use_role_token_and_explicit_token_wins(fake, run_cli):
    fake.respond("POST", "/v1/grants/grt_1/revoke", {"revocation_id": "rev_1", "seq": 5, "committed_at": 1.0, "grant_ids": ["grt_1"]})
    assert run_cli("revoke", "grt_1", "--reason", "incident").exit_code == 0
    assert fake.last("POST", "/v1/grants/grt_1/revoke").headers["authorization"] == "Bearer dev-responder"

    assert run_cli("--token", "real-token", "--tenant", "globex", "revoke", "grt_1", "--reason", "x").exit_code == 0
    assert fake.last("POST", "/v1/grants/grt_1/revoke").headers["authorization"] == "Bearer real-token"


def test_server_error_detail_is_shown_and_exit_is_nonzero(fake, run_cli):
    fake.respond("POST", "/v1/grants/grt_1/revoke", {"detail": "role viewer cannot revoke"}, status=403)
    result = run_cli("revoke", "grt_1", "--reason", "x")
    assert result.exit_code == 1
    assert "HTTP 403: role viewer cannot revoke" in result.stderr
    assert "role 'responder'" in result.stderr


def test_unknown_resource_is_an_error(fake, run_cli):
    result = run_cli("grant", "tree", "grt_missing")
    assert result.exit_code == 1
    assert "HTTP 404" in result.stderr


def test_unreachable_control_is_a_clear_error(monkeypatch, run_cli):
    from warpy.cli import client as client_module

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    monkeypatch.setattr(
        client_module, "new_http_client", lambda base_url: httpx.Client(base_url=base_url, transport=httpx.MockTransport(refuse))
    )
    result = run_cli("grant", "ls")
    assert result.exit_code == 1
    assert "cannot reach warpy-control" in result.stderr


def test_missing_required_option_is_a_usage_error(fake, run_cli):
    result = run_cli("revoke", "grt_1")  # --reason is required
    assert result.exit_code == 2
    assert fake.requests == []


def test_json_flag_prints_raw_response(fake, run_cli):
    fake.respond("GET", "/v1/grants", [{"grant_id": "grt_1"}])
    result = run_cli("--json", "grant", "ls")
    assert result.exit_code == 0
    assert '"grant_id": "grt_1"' in result.stdout
