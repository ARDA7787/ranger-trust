"""Grant and incident-response commands: tree rendering, acks, previews, revoke/withdraw, suspend."""

import time

from warpy.cli.grant_commands import ack_rows, grant_tree_lines


def grant(grant_id, subject="maya", deployment="dep-claims-assistant", run="run_1", parent=None, status="active", expires_in=3600.0):
    return {
        "grant_id": grant_id,
        "tenant": "acme",
        "parent_id": parent,
        "root_id": "grt_root",
        "subject": subject,
        "deployment_id": deployment,
        "run_id": run,
        "purpose": "claim-review",
        "purpose_version": 3,
        "scope": {"tools": ["claims/get_claim"], "resources": ["case:C-184"], "recipients": ["agent"], "can_delegate": True, "max_depth": 2},
        "issued_at": time.time(),
        "expires_at": time.time() + expires_in,
        "status": status,
    }


TREE = {
    "grant": grant("grt_root"),
    "children": [
        {"grant": grant("grt_child", deployment="dep-doc-specialist", run="run_2", parent="grt_root"), "children": [
            {"grant": grant("grt_grandchild", deployment="dep-doc-specialist", run="run_3", parent="grt_child", status="revoked"), "children": []},
        ]},
        {"grant": grant("grt_child2", run="run_4", parent="grt_root", expires_in=-5), "children": []},
    ],
}


def test_grant_tree_lines_show_nesting_status_and_scope():
    lines = grant_tree_lines(TREE)
    assert lines[0].startswith("grt_root  [ACTIVE]  subject maya  deployment dep-claims-assistant  run run_1  purpose claim-review@3")
    assert "scope: tools claims/get_claim | resources case:C-184 | recipients agent | delegate depth<=2" in lines[1]
    assert lines[2].startswith("├─ grt_child  [ACTIVE]") and "deployment dep-doc-specialist" in lines[2]
    assert lines[4].startswith("│  └─ grt_grandchild  [REVOKED]")
    assert lines[6].startswith("└─ grt_child2  [EXPIRED]")


def test_grant_tree_command(fake, run_cli):
    fake.respond("GET", "/v1/grants/grt_root/tree", TREE)
    result = run_cli("grant", "tree", "grt_root")
    assert result.exit_code == 0, result.output
    assert "└─ grt_grandchild  [REVOKED]" in result.stdout


def test_grant_ls_table(fake, run_cli):
    fake.respond("GET", "/v1/grants", [grant("grt_root"), grant("grt_dev", subject="dev", run="run_9")])
    result = run_cli("grant", "ls", "--status", "active", "--deployment", "dep-claims-assistant")
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert lines[0].split() == ["GRANT", "PARENT", "SUBJECT", "DEPLOYMENT", "RUN", "PURPOSE", "STATUS", "EXPIRES"]
    assert "grt_dev" in lines[2] and "dev" in lines[2]
    assert fake.last("GET", "/v1/grants").query == {"tenant": "acme", "status": "active", "deployment_id": "dep-claims-assistant"}


REVOCATION = {"revocation_id": "rev_1", "seq": 42, "committed_at": 1000.0, "grant_ids": ["grt_root"]}


def test_ack_rows_all_within_target():
    revocation = {**REVOCATION, "boundaries": [
        {"boundary_id": "gateway-1", "acked": True, "acked_at": 1000.4, "latency_ms": 400.0},
        {"boundary_id": "claims-data-1", "acked": True, "acked_at": 1001.2, "latency_ms": 1200.0},
    ]}
    rows, all_ok = ack_rows(revocation, now=1002.0)
    assert all_ok
    assert rows[0][1] == "✔ acked" and rows[0][3] == "400 ms"


def test_ack_rows_late_pending_and_overdue_fail():
    late = {**REVOCATION, "boundaries": [{"boundary_id": "gateway-1", "acked": True, "acked_at": 1031.0, "latency_ms": 31000.0}]}
    assert ack_rows(late, now=1040.0)[1] is False
    pending = {**REVOCATION, "boundaries": [{"boundary_id": "gateway-1", "acked": False, "acked_at": None, "latency_ms": None}]}
    rows, all_ok = ack_rows(pending, now=1005.0)
    assert not all_ok and rows[0][1] == "… pending"
    rows, all_ok = ack_rows(pending, now=1045.0)
    assert not all_ok and rows[0][1] == "✘ overdue"
    assert ack_rows({**REVOCATION, "boundaries": []})[1] is False  # nothing acked = cannot claim success


def test_acks_command_exit_codes(fake, run_cli):
    fake.respond("GET", "/v1/revocations/rev_1", {**REVOCATION, "boundaries": [
        {"boundary_id": "gateway-1", "acked": True, "acked_at": 1000.4, "latency_ms": 400.0},
        {"boundary_id": "claims-data-1", "acked": True, "acked_at": 1000.9, "latency_ms": 900.0},
    ]})
    result = run_cli("acks", "rev_1")
    assert result.exit_code == 0, result.output
    assert "gateway-1" in result.stdout and "claims-data-1" in result.stdout
    assert "all boundaries acked within 30 s: yes" in result.stdout

    fake.respond("GET", "/v1/revocations/rev_1", {**REVOCATION, "boundaries": [
        {"boundary_id": "gateway-1", "acked": False, "acked_at": None, "latency_ms": None},
    ]})
    result = run_cli("acks", "rev_1")
    assert result.exit_code == 1
    assert "✘ overdue" in result.stdout and "within 30 s: NO" in result.stdout


def test_preview_revoke(fake, run_cli):
    fake.respond("GET", "/v1/grants/grt_root/preview-revoke", {"grants": ["grt_root", "grt_child"], "runs": ["run_1", "run_2"], "deployments": ["dep-claims-assistant", "dep-doc-specialist"], "subjects": ["maya"]})
    result = run_cli("preview", "revoke", "grt_root")
    assert result.exit_code == 0
    assert "grants         2  grt_child, grt_root" in result.stdout
    assert all(r.method == "GET" for r in fake.requests)  # a preview never writes


def test_preview_suspend_unions_runs_and_grant_trees(fake, run_cli):
    fake.respond("GET", "/v1/runs", [{"run_id": "run_1", "status": "active"}, {"run_id": "run_old", "status": "finished"}])
    fake.respond("GET", "/v1/grants", [grant("grt_root")])
    fake.respond("GET", "/v1/grants/grt_root/preview-revoke", {"grants": ["grt_root", "grt_child"], "runs": ["run_1", "run_2"], "deployments": ["dep-doc-specialist"], "subjects": ["maya"]})
    result = run_cli("--json", "preview", "suspend", "dep-claims-assistant")
    assert result.exit_code == 0, result.output
    assert '"run_old"' not in result.stdout
    assert '"dep-claims-assistant"' in result.stdout and '"grt_child"' in result.stdout
    assert fake.last("GET", "/v1/grants").query["status"] == "active"


def test_withdraw_sends_only_given_filters(fake, run_cli):
    fake.respond("POST", "/v1/subjects/maya/revoke", {"revocation_id": "rev_2", "seq": 7, "committed_at": 1.0, "grant_ids": ["grt_a", "grt_b"]})
    result = run_cli("withdraw", "maya", "--resource", "case:C-184")
    assert result.exit_code == 0
    assert fake.last("POST", "/v1/subjects/maya/revoke").body == {"reason": "delegation withdrawn", "resource": "case:C-184"}
    assert "2 grant(s)" in result.stdout and "warpy acks rev_2" in result.stdout


def test_suspend_and_resume_hit_the_right_endpoints(fake, run_cli):
    for path in ("/v1/deployments/dep-x/suspend", "/v1/runs/run_1/suspend", "/v1/mandates/mdt-1/suspend", "/v1/deployments/dep-x/resume", "/v1/mandates/mdt-1/resume"):
        fake.respond("POST", path, {"ok": True})
    assert run_cli("suspend", "deployment", "dep-x").exit_code == 0
    assert run_cli("suspend", "run", "run_1").exit_code == 0
    assert run_cli("suspend", "mandate", "mdt-1").exit_code == 0
    assert run_cli("resume", "deployment", "dep-x").exit_code == 0
    assert run_cli("resume", "mandate", "mdt-1").exit_code == 0
    assert fake.last("POST", "/v1/runs/run_1/suspend").headers["authorization"] == "Bearer dev-responder"
    assert run_cli("resume", "run", "run_1").exit_code == 2  # runs cannot be resumed


def test_approve_op_uses_approver_and_ttl(fake, run_cli):
    fake.respond("POST", "/v1/approvals", {"op_hash": "sha256:abc"})
    result = run_cli("approve-op", "sha256:abc", "--ttl", "120")
    assert result.exit_code == 0
    request = fake.last("POST", "/v1/approvals")
    assert request.headers["authorization"] == "Bearer dev-approver"
    assert request.body == {"tenant": "acme", "op_hash": "sha256:abc", "ttl_seconds": 120}
