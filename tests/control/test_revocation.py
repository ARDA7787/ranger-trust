"""Recursive revocation, tombstones, preview, subject/mandate/deployment withdrawal, ack latency."""

from tests.control.helpers import acme_bundle, assert_oauth_error


def build_tree(control) -> dict:
    """Maya's root -> child -> grandchild, plus a sibling child, plus Dev's separate tree."""
    root = control.task_grant()
    child = control.child_grant(root["access_token"], "dep-doc-specialist")
    grandchild = control.child_grant(child["access_token"], "dep-reader")
    sibling = control.child_grant(root["access_token"], "dep-reader")
    other = control.task_grant(sub="dev", resources=["case:C-200"])
    return {"root": root, "child": child, "grandchild": grandchild, "sibling": sibling, "other": other}


def status(control, grant: dict) -> str:
    return control.get(f"/v1/grants/{grant['grant_id']}")["status"]


def test_revoking_child_cascades_to_grandchild_only(control):
    tree = build_tree(control)
    before = len(control.events())
    result = control.post(f"/v1/grants/{tree['child']['grant_id']}/revoke", {"reason": "maya withdrew"})
    assert sorted(result["grant_ids"]) == sorted([tree["child"]["grant_id"], tree["grandchild"]["grant_id"]])
    assert result["revocation_id"].startswith("rvk_") and result["seq"] > before and result["committed_at"] > 0
    assert status(control, tree["child"]) == status(control, tree["grandchild"]) == "revoked"
    for untouched in ("root", "sibling", "other"):
        assert status(control, tree[untouched]) == "active"
    new_events = control.events(since=before)
    assert [e["type"] for e in new_events] == ["grant.revoked"]
    assert new_events[0]["data"]["revocation_id"] == result["revocation_id"]
    assert new_events[0]["seq"] == result["seq"]


def test_revoking_root_revokes_whole_tree_but_not_other_people(control):
    tree = build_tree(control)
    control.post(f"/v1/grants/{tree['root']['grant_id']}/revoke", {"reason": "x"})
    for name in ("root", "child", "grandchild", "sibling"):
        assert status(control, tree[name]) == "revoked"
    assert status(control, tree["other"]) == "active"


def test_tombstone_cannot_be_undone(control):
    tree = build_tree(control)
    grant_id = tree["child"]["grant_id"]
    control.post(f"/v1/grants/{grant_id}/revoke", {"reason": "x"})
    # Revoking again, rolling back policy and resuming things never reactivate it.
    control.post(f"/v1/grants/{grant_id}/revoke", {"reason": "again"})
    control.activate(acme_bundle(version="v2"))
    control.rollback("v1")
    control.post("/v1/deployments/dep-doc-specialist/resume")
    assert status(control, tree["child"]) == "revoked"
    assert status(control, tree["grandchild"]) == "revoked"
    assert_oauth_error(control.delegate(tree["child"]["access_token"], "dep-reader"), "invalid_grant", "revoked")


def test_preview_revoke_changes_nothing(control):
    tree = build_tree(control)
    before = len(control.events())
    preview = control.get(f"/v1/grants/{tree['child']['grant_id']}/preview-revoke")
    assert preview["grants"] == sorted([tree["child"]["grant_id"], tree["grandchild"]["grant_id"]])
    assert preview["deployments"] == ["dep-doc-specialist", "dep-reader"]
    assert preview["subjects"] == ["maya"]
    assert sorted(preview["runs"]) == sorted([tree["child"]["run_id"], tree["grandchild"]["run_id"]])
    assert len(control.events()) == before
    assert status(control, tree["child"]) == "active"


def test_grant_tree_endpoint(control):
    tree = build_tree(control)
    node = control.get(f"/v1/grants/{tree['root']['grant_id']}/tree")
    assert node["grant"]["grant_id"] == tree["root"]["grant_id"]
    child_ids = {c["grant"]["grant_id"] for c in node["children"]}
    assert child_ids == {tree["child"]["grant_id"], tree["sibling"]["grant_id"]}


def test_subject_revoke_with_resource_filter(control):
    c184 = control.task_grant(resources=["case:C-184"])
    c185 = control.task_grant(resources=["case:C-185"])
    dev = control.task_grant(sub="dev", resources=["case:C-200"])
    result = control.post("/v1/subjects/maya/revoke", {"reason": "withdraw C-184", "resource": "case:C-184"})
    assert result["grant_ids"] == [c184["grant_id"]]
    assert status(control, c184) == "revoked"
    assert status(control, c185) == status(control, dev) == "active"


def test_withdrawing_one_purpose_keeps_her_other_grant_on_the_same_case(control):
    """Person, case and tool are the same. Only the authority differs."""
    bundle = acme_bundle(version="v2")
    bundle["purposes"]["quality-sampling"]["trusted_issuers"].append("claims-system")
    control.activate(bundle)
    review = control.task_grant()
    child = control.child_grant(review["access_token"])
    sampling = control.task_grant(purpose="quality-sampling", purpose_version=1)
    result = control.post(
        "/v1/subjects/maya/revoke", {"reason": "withdraw", "purpose": "claim-review", "resource": "case:C-184"}
    )
    assert result["grant_ids"] == sorted([review["grant_id"], child["grant_id"]])
    assert status(control, review) == status(control, child) == "revoked"
    assert status(control, sampling) == "active"


def test_claims_system_token_can_revoke_subject(control):
    grant = control.task_grant()
    response = control.client.post(
        "/v1/subjects/maya/revoke", json={"reason": "user withdrew"}, headers={"Authorization": "Bearer dev-claims-system"}
    )
    assert response.status_code == 200, response.text
    assert status(control, grant) == "revoked"


def test_mandate_suspend_revokes_its_grants_and_resume_does_not_restore(control):
    grant = control.mandate_grant().json()
    maya = control.task_grant()
    control.post("/v1/mandates/mdt-nightly-quality/suspend", {"reason": "sponsor left"})
    assert status(control, grant) == "revoked" and status(control, maya) == "active"
    control.post("/v1/mandates/mdt-nightly-quality/resume")
    assert status(control, grant) == "revoked"
    assert control.mandate_grant().status_code == 200


def test_deployment_suspend_suspends_active_runs(control):
    maya = control.task_grant()
    dev = control.task_grant(sub="dev", resources=["case:C-200"])
    before = len(control.events())
    result = control.post("/v1/deployments/dep-claims-assistant/suspend")
    assert sorted(result["suspended_runs"]) == sorted([maya["run_id"], dev["run_id"]])
    types = [e["type"] for e in control.events(since=before)]
    assert types == ["deployment.updated", "run.updated", "run.updated"]
    runs = {r["run_id"]: r["status"] for r in control.get("/v1/runs", tenant="acme", deployment_id="dep-claims-assistant")}
    assert set(runs.values()) == {"suspended"}
    # Resuming the deployment does not resume the suspended runs.
    control.post("/v1/deployments/dep-claims-assistant/resume")
    runs = {r["run_id"]: r["status"] for r in control.get("/v1/runs", tenant="acme", deployment_id="dep-claims-assistant")}
    assert set(runs.values()) == {"suspended"}


def test_run_suspend(control):
    grant = control.task_grant()
    assert control.post(f"/v1/runs/{grant['run_id']}/suspend")["status"] == "suspended"
    assert_oauth_error(control.delegate(grant["access_token"]), "invalid_grant", "run")


def test_revocation_ack_latency_per_boundary(control):
    grant = control.task_grant()
    result = control.post(f"/v1/grants/{grant['grant_id']}/revoke", {"reason": "x"})
    before = control.get(f"/v1/revocations/{result['revocation_id']}")
    assert {b["boundary_id"]: b["acked"] for b in before["boundaries"]} == {"gateway-1": False, "claims-data-1": False}

    # An ack below the revocation seq does not count; one at or above it does.
    for seq in (result["seq"] - 1, result["seq"]):
        response = control.client.post(
            "/v1/boundaries/gateway-1/ack",
            json={"seq": seq, "policy_versions": {"acme": "v1"}, "lease_until": 0, "clock_offset_ms": 1.5},
            headers=control.boundary_headers("gateway-1"),
        )
        assert response.status_code == 200, response.text
        if seq < result["seq"]:
            view = control.get(f"/v1/revocations/{result['revocation_id']}")
            assert not {b["boundary_id"]: b for b in view["boundaries"]}["gateway-1"]["acked"]
    view = control.get(f"/v1/revocations/{result['revocation_id']}")
    gateway = {b["boundary_id"]: b for b in view["boundaries"]}["gateway-1"]
    assert gateway["acked"] and gateway["latency_ms"] >= 0
    assert view["grant_ids"] == [grant["grant_id"]]
    listed = {b["id"]: b for b in control.get("/v1/boundaries")}
    assert listed["gateway-1"]["last_ack_seq"] == result["seq"]
    assert listed["gateway-1"]["policy_versions"] == {"acme": "v1"}


def test_boundary_cannot_ack_for_another(control):
    response = control.client.post("/v1/boundaries/claims-data-1/ack", json={"seq": 1}, headers=control.boundary_headers("gateway-1"))
    assert response.status_code == 403


def test_approval_is_recorded_and_streamed(control):
    body = control.post("/v1/approvals", {"tenant": "acme", "op_hash": "sha256:abc", "ttl_seconds": 600}, role="approver")
    assert body["approver"] == "bob" and body["expires_at"] > 0
    assert control.events()[-1]["type"] == "approval.granted"
    control.post("/v1/approvals", {"tenant": "acme", "op_hash": "sha256:abc"}, role="responder", expect=403)
