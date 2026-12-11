"""Registry, route map, observe report and cutover verify (pass and fail)."""

import time

from warpy.cli.migration_commands import observe_summary

LEGACY = {"id": "direct:claims-shared-key", "tenant": "acme", "kind": "direct", "target": "http://127.0.0.1:8703/legacy/claims/C-184",
          "credential": "claims-shared-key", "coverage": "unknown", "evidence": "shared API key"}
GATEWAY = {"id": "gateway:claims-mcp", "tenant": "acme", "kind": "gateway", "target": "http://127.0.0.1:8701/mcp/claims",
           "credential": "warpy-grant", "coverage": "enforced", "evidence": "decided by gateway-1"}


def test_deployments_show_idle_flag(fake, run_cli):
    fake.respond("GET", "/v1/deployments", [
        {"deployment_id": "dep-claims-assistant", "tenant": "acme", "agent_id": "claims-assistant", "version_id": "claims-assistant@1",
         "status": "active", "last_seen": time.time() - 5, "active_runs": 2, "idle": False},
        {"deployment_id": "dep-nightly-report", "tenant": "acme", "agent_id": "nightly-report", "version_id": "nightly-report@1",
         "status": "active", "last_seen": None, "active_runs": 0, "idle": True},
    ])
    result = run_cli("deployments")
    assert result.exit_code == 0, result.output
    nightly = next(line for line in result.stdout.splitlines() if "dep-nightly-report" in line)
    assert "never" in nightly and nightly.rstrip().endswith("IDLE")


def test_boundaries_show_lease_and_versions(fake, run_cli):
    now = time.time()
    fake.respond("GET", "/v1/boundaries", [
        {"id": "gateway-1", "kind": "gateway", "last_ack_seq": 41, "last_ack_at": now - 1, "policy_versions": {"acme": "v3"}, "lease_until": now + 9},
        {"id": "claims-data-1", "kind": "data", "last_ack_seq": 12, "last_ack_at": now - 60, "policy_versions": {}, "lease_until": now - 50},
    ])
    result = run_cli("boundaries")
    assert result.exit_code == 0
    assert "fresh" in result.stdout and "acme=v3" in result.stdout
    assert "EXPIRED" in next(line for line in result.stdout.splitlines() if "claims-data-1" in line)


def test_sightings(fake, run_cli):
    fake.respond("GET", "/v1/sightings", [{"id": "sgt_1", "tenant": "acme", "boundary_id": "gateway-1", "source": "gateway-1", "kind": "invalid_token", "detail": {"ip": "10.0.0.7"}, "at": time.time()}])
    result = run_cli("sightings")
    assert result.exit_code == 0
    assert "invalid_token" in result.stdout and '{"ip":"10.0.0.7"}' in result.stdout


def test_routes_map_sorts_worst_coverage_first(fake, run_cli):
    fake.respond("GET", "/v1/routes", [GATEWAY, LEGACY])
    result = run_cli("routes", "map")
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert "direct:claims-shared-key" in lines[1] and "UNKNOWN" in lines[1]
    assert "2 route(s): 1 enforced, 0 observable, 1 unknown" in result.stdout


def test_routes_add(fake, run_cli):
    fake.respond("POST", "/v1/routes", GATEWAY)
    result = run_cli("routes", "add", "--id", "job:nightly", "--kind", "job", "--target", "cron nightly-report", "--credential", "warpy-grant", "--coverage", "observable")
    assert result.exit_code == 0, result.output
    request = fake.last("POST", "/v1/routes")
    assert request.body["tenant"] == "acme" and request.body["coverage"] == "observable"
    assert request.headers["authorization"] == "Bearer dev-responder"


def observed(verdict, reason, action="claims/get_claim", subject="maya", deployment="dep-claims-assistant", enforced=False, boundary="gateway"):
    return {"verdict": verdict, "reason": reason, "action": action, "subject": subject, "deployment_id": deployment,
            "purpose": "claim-review", "purpose_version": 3, "enforced": enforced, "boundary": boundary}


RECORDS = [
    observed("allow", "allowed"),
    observed("allow", "allowed", action="claims/list_documents"),
    observed("deny", "out_of_scope", subject="dev"),
    observed("deny", "out_of_scope"),
    observed("deny", "purpose_mismatch", action="claims/export_claim"),
    observed("deny", "policy_denied", enforced=True),  # enforced: not a would-be denial
    observed("allow", "allowed", action="read:claims", boundary="data"),  # data reads are not tools
]


def test_observe_summary_groups_denials_and_suggests_tools():
    summary = observe_summary(RECORDS)
    assert summary["observed"] == 6 and summary["would_deny"] == 3
    assert summary["denials_by_reason"] == [("out_of_scope", 2), ("purpose_mismatch", 1)]
    assert ("claims/export_claim", 1) in summary["denials_by_tool"]
    assert summary["suggested_tools_by_deployment"] == {"dep-claims-assistant": ["claims/get_claim", "claims/list_documents"]}
    assert summary["suggested_tools_by_purpose"] == {"claim-review@3": ["claims/get_claim", "claims/list_documents"]}


def test_observe_report_command(fake, run_cli):
    fake.respond("GET", "/v1/evidence/records", RECORDS)
    result = run_cli("observe", "report", "--since-hours", "24")
    assert result.exit_code == 0, result.output
    assert "3 would have been DENIED" in result.stdout
    assert "deployment dep-claims-assistant: claims/get_claim, claims/list_documents" in result.stdout
    assert "since" in fake.last("GET", "/v1/evidence/records").query


def test_observe_report_without_observe_records(fake, run_cli):
    fake.respond("GET", "/v1/evidence/records", [observed("allow", "allowed", enforced=True)])
    result = run_cli("observe", "report")
    assert result.exit_code == 0 and "no observe-mode records" in result.stdout


def test_cutover_verify_passes_when_every_route_rejects(fake, run_cli):
    fake.respond("GET", "/v1/routes", [GATEWAY, LEGACY])
    fake.respond("GET", "/legacy/claims/C-184", {"detail": "legacy route disabled"}, status=401)
    result = run_cli("cutover", "verify", "--key", "s3cret")
    assert result.exit_code == 0, result.output
    assert "cutover PASS: 1/1 route(s)" in result.stdout
    assert fake.last("GET", "/legacy/claims/C-184").headers["x-claims-api-key"] == "s3cret"
    assert not any(r.path == "/mcp/claims" for r in fake.requests)  # only routes using that credential


def test_cutover_verify_fails_when_a_route_still_accepts(fake, run_cli):
    fake.respond("GET", "/v1/routes", [LEGACY])
    fake.respond("GET", "/legacy/claims/C-184", {"case_id": "C-184", "claimant_phone": "+1-555-0142"})
    result = run_cli("cutover", "verify", "--key", "s3cret")
    assert result.exit_code == 1
    assert "STILL ACCEPTS the shared credential (HTTP 200)" in result.stdout
    assert "cutover FAIL: 0/1" in result.stdout


def test_cutover_verify_unprobeable_route_and_extra_targets_fail_closed(fake, run_cli):
    queue = {**LEGACY, "id": "queue:claims-export", "kind": "queue", "target": "amqp://claims-export"}
    fake.respond("GET", "/v1/routes", [queue])
    fake.respond("GET", "/other/legacy", {}, status=403)
    result = run_cli("cutover", "verify", "--key", "k", "--target", "http://127.0.0.1:9999/other/legacy")
    assert result.exit_code == 1
    assert "UNVERIFIED: not an HTTP route" in result.stdout
    assert "rejected (HTTP 403)" in result.stdout


def test_cutover_verify_404_is_not_proof_of_rejection(fake, run_cli):
    fake.respond("GET", "/v1/routes", [LEGACY])  # the legacy path is not served: fake answers 404
    result = run_cli("cutover", "verify", "--key", "k")
    assert result.exit_code == 1
    assert "UNVERIFIED: HTTP 404, expected 401/403" in result.stdout


def test_cutover_verify_needs_key_and_routes(fake, run_cli):
    result = run_cli("cutover", "verify")
    assert result.exit_code == 1 and "--key" in result.stderr
    fake.respond("GET", "/v1/routes", [GATEWAY])
    result = run_cli("cutover", "verify", "--key", "k")
    assert result.exit_code == 1 and "no enumerated route uses credential 'claims-shared-key'" in result.stderr


def test_observe_report_names_only_simulated_behavior_limits(fake, run_cli) -> None:
    simulated = observed("deny", "behavior_limit") | {
        "behavior": {"rule": "calls_per_minute", "simulated_deny": True},
    }
    enforced = simulated | {"enforced": True, "behavior": {"rule": "calls_per_workflow", "simulated_deny": False}}
    fake.respond("GET", "/v1/evidence/records", [*RECORDS, simulated, enforced])
    result = run_cli("observe", "report")
    assert result.exit_code == 0, result.output
    assert "Simulated behavior denials by limit" in result.stdout
    assert "calls_per_minute" in result.stdout and "calls_per_workflow" not in result.stdout
    assert observe_summary([simulated, enforced])["behavior_denials_by_rule"] == [("calls_per_minute", 1)]
