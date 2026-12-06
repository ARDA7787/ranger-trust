"""SCIM deprovisioning cascade, and the policy bundle lifecycle (separation of duties, retirement)."""

from tests.control.helpers import acme_bundle, assert_oauth_error
from warpy.core.tokens import TOKEN_TYPE_TASK_ASSERTION


def scim_disable(control, user: str) -> dict:
    response = control.client.patch(
        f"/scim/v2/Users/{user}",
        json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
        headers=control.headers("responder"),
    )
    assert response.status_code == 200, response.text
    return response.json()


# --- SCIM ----------------------------------------------------------------------


def test_scim_create_user(control):
    body = control.post(
        "/scim/v2/Users",
        {"userName": "lena", "active": True, "groups": [{"value": "claims-adjusters"}], "urn:warpy:tenant": "acme"},
        expect=201,
    )
    assert body["id"] == "lena" and body["active"] is True
    principals = {p["principal_id"]: p for p in control.get("/v1/principals", tenant="acme")}
    assert principals["lena"]["groups"] == ["claims-adjusters"]
    assert control.events()[-1]["type"] == "principal.updated"


def test_scim_deprovision_disables_and_cascades_in_one_commit(control):
    root = control.task_grant()
    child = control.child_grant(root["access_token"])
    dev = control.task_grant(sub="dev", resources=["case:C-200"])
    before = len(control.events())

    body = scim_disable(control, "maya")
    assert body["active"] is False
    assert sorted(body["urn:warpy:revocation"]["grant_ids"]) == sorted([root["grant_id"], child["grant_id"]])

    new_events = control.events(since=before)
    assert [e["type"] for e in new_events] == ["principal.updated", "grant.revoked"]
    assert new_events[0]["data"]["status"] == "disabled"
    for grant in (root, child):
        assert control.get(f"/v1/grants/{grant['grant_id']}")["status"] == "revoked"
    assert control.get(f"/v1/grants/{dev['grant_id']}")["status"] == "active"
    # No new grants for a disabled person.
    response = control.exchange(control.task_assertion(), TOKEN_TYPE_TASK_ASSERTION, "dep-claims-assistant")
    assert_oauth_error(response, "invalid_grant", "maya")


def test_scim_reenable_does_not_restore_grants(control):
    grant = control.task_grant()
    scim_disable(control, "maya")
    response = control.client.patch(
        "/scim/v2/Users/maya",
        json={"Operations": [{"op": "replace", "value": {"active": True}}]},
        headers=control.headers("responder"),
    )
    assert response.status_code == 200 and response.json()["active"] is True
    assert control.get(f"/v1/grants/{grant['grant_id']}")["status"] == "revoked"


def test_scim_rejects_unsupported_patch(control):
    response = control.client.patch(
        "/scim/v2/Users/maya",
        json={"Operations": [{"op": "replace", "path": "displayName", "value": "M"}]},
        headers=control.headers("responder"),
    )
    assert response.status_code == 400


# --- bundles -------------------------------------------------------------------


def test_author_cannot_approve_own_bundle(control):
    control.post("/v1/policy-bundles", {"bundle": acme_bundle(version="v2")}, role="author")
    # The approver role is needed...
    control.post("/v1/policy-bundles/acme/v2/approve", role="author", expect=403)
    # ...and the approver must be a different person from the author.
    tokens = dict(control.settings.operator_tokens)
    tokens["alice-approver"] = {"name": "alice", "role": "approver"}
    control.settings.operator_tokens = tokens
    response = control.client.post("/v1/policy-bundles/acme/v2/approve", headers={"Authorization": "Bearer alice-approver"})
    assert response.status_code == 403
    assert "different" in response.json()["detail"]
    assert control.get("/v1/policy-bundles/acme/active")["version"] == "v1"
    body = control.post("/v1/policy-bundles/acme/v2/approve", role="approver")
    assert body["status"] == "active" and body["approver"] == "bob" and body["author"] == "alice"


def test_propose_returns_proposed_and_duplicate_version_conflicts(control):
    body = control.post("/v1/policy-bundles", {"bundle": acme_bundle(version="v2")}, role="author")
    assert body == {"tenant": "acme", "version": "v2", "status": "proposed", "author": "alice"}
    control.post("/v1/policy-bundles", {"bundle": acme_bundle(version="v2")}, role="author", expect=409)
    history = {h["version"]: h for h in control.get("/v1/policy-bundles/acme")}
    assert history["v1"]["status"] == "active" and history["v2"]["status"] == "proposed"


def test_activation_retires_missing_purposes_and_emits_events(control):
    before = len(control.events())
    control.activate(acme_bundle(version="v2", quality=False))
    new_events = control.events(since=before)
    purpose_events = [e["data"] for e in new_events if e["type"] == "purpose.updated"]
    assert {"name": "quality-sampling", "version": 1, "status": "retired", "tenant": "acme"} in purpose_events
    assert new_events[-1]["type"] == "policy.activated" and new_events[-1]["data"]["version"] == "v2"
    # The mandate's purpose is retired: no new mandate grants.
    assert_oauth_error(control.mandate_grant(), "invalid_grant", "quality-sampling")


def test_rollback_reactivates_old_bundle_and_never_touches_grants(control):
    grant = control.task_grant()
    control.post(f"/v1/grants/{grant['grant_id']}/revoke", {"reason": "x"})
    live = control.task_grant(resources=["case:C-185"])
    control.activate(acme_bundle(version="v2", quality=False))
    before = len(control.events())
    control.post("/v1/policy-bundles/acme/v1/rollback", role="approver")
    assert control.get("/v1/policy-bundles/acme/active")["version"] == "v1"
    types = {e["type"] for e in control.events(since=before)}
    assert "grant.revoked" not in types and "grant.issued" not in types and "policy.activated" in types
    assert control.get(f"/v1/grants/{grant['grant_id']}")["status"] == "revoked"
    assert control.get(f"/v1/grants/{live['grant_id']}")["status"] == "active"
    assert control.mandate_grant().status_code == 200


def test_retiring_a_purpose_revokes_its_grants_and_rollback_cannot_revive_them(control):
    mandate = control.mandate_grant()
    assert mandate.status_code == 200, mandate.text
    grant_id = mandate.json()["grant_id"]
    review = control.task_grant()  # claim-review stays in the bundle: untouched
    control.activate(acme_bundle(version="v2", quality=False))
    assert control.get(f"/v1/grants/{grant_id}")["status"] == "revoked"
    assert control.get(f"/v1/grants/{review['grant_id']}")["status"] == "active"
    control.post("/v1/policy-bundles/acme/v1/rollback", role="approver")
    assert control.get(f"/v1/grants/{grant_id}")["status"] == "revoked"


def test_rollback_needs_a_previously_approved_bundle(control):
    control.post("/v1/policy-bundles", {"bundle": acme_bundle(version="v9")}, role="author")
    control.post("/v1/policy-bundles/acme/v9/rollback", role="approver", expect=409)
