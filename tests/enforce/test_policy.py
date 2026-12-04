"""Local engine vs a fake Ranger PDP: same answers on the shared fixtures; Ranger errors deny."""

import time

import httpx
import pytest
from fastapi import FastAPI

from warpy.core.bundle import DATA_SERVICE, TOOLS_SERVICE, AccessRequest, evaluate
from warpy.enforce.policy import LocalPolicyEngine, RangerPdpEngine, from_ranger_multi_result, to_ranger_multi_request

from tests.enforce.fake_control import ServerThread
from tests.enforce.fixtures import acme_bundle

BUNDLE = acme_bundle()


def tool_request(user: str, groups: list[str], tool: str, context: dict[str, str]) -> AccessRequest:
    return AccessRequest(
        service=TOOLS_SERVICE,
        user=user,
        groups=groups,
        resource={"tenant": "acme", "server": "claims", "tool": tool},
        access="invoke",
        context=context,
    )


REVIEW = {"purpose": "claim-review", "purpose_version": "3", "deployment": "dep-claims-assistant", "recipient": "agent"}
ADJUSTER = ["claims-adjusters"]
DEPLOYMENTS = ["deployments"]

# (name, request, expected allowed)
FIXTURES = [
    # Shared deployment: Maya and Dev both use dep-claims-assistant.
    ("maya via shared deployment", tool_request("maya", ADJUSTER, "get_claim", REVIEW), True),
    ("dev via shared deployment", tool_request("dev", ADJUSTER, "get_claim", REVIEW), True),
    ("shared deployment itself", tool_request("dep-claims-assistant", DEPLOYMENTS, "get_claim", REVIEW), True),
    # Narrower child: the specialist may read documents but not send summaries.
    ("specialist reads documents", tool_request("dep-doc-specialist", DEPLOYMENTS, "read_documents", REVIEW), True),
    ("specialist cannot send", tool_request("dep-doc-specialist", DEPLOYMENTS, "send_summary", REVIEW), False),
    # Explicit deny wins over the deployment's allow.
    ("export is denied for everyone", tool_request("dep-claims-assistant", DEPLOYMENTS, "export_case", REVIEW), False),
    # Changed arguments: a different tool or purpose than the policy allows.
    ("nightly cannot approve payments", tool_request("dep-nightly-report", DEPLOYMENTS, "approve_payment", REVIEW), False),
    ("adjuster under the wrong purpose", tool_request("maya", ADJUSTER, "get_claim", {**REVIEW, "purpose": "quality-sampling"}), False),
    # Missing context never satisfies a condition.
    ("missing purpose context", tool_request("maya", ADJUSTER, "get_claim", {"deployment": "dep-claims-assistant"}), False),
    # Mandate subject: user = mandate ID, groups = [department].
    ("mandate reads claims", tool_request("mdt-nightly-quality", ["claims-quality"], "get_claim", {**REVIEW, "purpose": "quality-sampling"}), True),
    # Data service.
    (
        "adjuster selects claims",
        AccessRequest(service=DATA_SERVICE, user="maya", groups=ADJUSTER, resource={"tenant": "acme", "dataset": "claims"}, access="select", context=REVIEW),
        True,
    ),
    (
        "quality cannot select attachments",
        AccessRequest(
            service=DATA_SERVICE, user="mdt-nightly-quality", groups=["claims-quality"], resource={"tenant": "acme", "dataset": "attachments"},
            access="select", context={**REVIEW, "purpose": "quality-sampling"},
        ),
        False,
    ),
]


def fake_pdp_app(delay: float = 0.0) -> FastAPI:
    """A stand-in Ranger PDP: decodes Ranger's JSON back into AccessRequests and evaluates the fixture policies."""
    app = FastAPI()
    hierarchy = {"agent-tools": ["tenant", "server", "tool"], "agent-data": ["tenant", "dataset"]}

    @app.post("/authz/v1/authorizeMulti")
    def authorize_multi(body: dict) -> dict:
        time.sleep(delay)
        service = body["context"]["serviceType"]
        answers = []
        for access in body["accesses"]:
            _, value = access["resource"]["name"].split(":", 1)
            request = AccessRequest(
                service=service,
                user=body["user"]["name"],
                groups=body["user"]["groups"],
                resource=dict(zip(hierarchy[service], value.split("."), strict=True)),
                access=access["permissions"][0],
                context=body["context"]["additionalInfo"],
            )
            result = evaluate(BUNDLE.policies, request)
            permission = {"access": {"decision": "ALLOW" if result.allowed else "DENY"}}
            if result.policy_id:
                permission["access"]["policy"] = {"id": result.policy_id, "version": 1}
            answers.append({"decision": "ALLOW" if result.allowed else "DENY", "permissions": {request.access: permission}})
        return {"requestId": body["requestId"], "accesses": answers}

    return app


@pytest.fixture(scope="module")
def pdp_url():
    with ServerThread(fake_pdp_app()) as server:
        yield server.url


@pytest.mark.parametrize("name,request_,expected", FIXTURES, ids=[f[0] for f in FIXTURES])
def test_local_engine_answers_fixtures(name, request_, expected):
    assert LocalPolicyEngine().authorize(BUNDLE, [request_])[0].allowed is expected


def test_ranger_engine_matches_local_engine(pdp_url):
    requests = [f[1] for f in FIXTURES]
    local = LocalPolicyEngine().authorize(BUNDLE, requests)
    ranger = RangerPdpEngine(pdp_url).authorize(BUNDLE, requests)
    assert [r.allowed for r in ranger] == [r.allowed for r in local] == [f[2] for f in FIXTURES]
    assert [r.policy_id for r in ranger] == [r.policy_id for r in local]


def test_ranger_engine_denies_when_pdp_unreachable():
    engine = RangerPdpEngine("http://127.0.0.1:9", timeout=0.5)
    results = engine.authorize(BUNDLE, [FIXTURES[0][1]])
    assert results[0].allowed is False
    assert "unavailable" in results[0].reason


def test_ranger_engine_denies_on_timeout():
    with ServerThread(fake_pdp_app(delay=1.0)) as server:
        results = RangerPdpEngine(server.url, timeout=0.2).authorize(BUNDLE, [FIXTURES[0][1]])
    assert results[0].allowed is False


def test_ranger_engine_denies_on_malformed_answer():
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"accesses": []}))
    engine = RangerPdpEngine("http://pdp", client=httpx.Client(transport=transport))
    assert engine.authorize(BUNDLE, [FIXTURES[0][1]])[0].allowed is False


def test_wire_mapping_shapes():
    request = FIXTURES[0][1]
    body = to_ranger_multi_request([request], {"agent-tools": "acme_agent_tools"})
    assert body["user"] == {"name": "maya", "groups": ["claims-adjusters"]}
    assert body["accesses"] == [{"resource": {"name": "tool:acme.claims.get_claim"}, "action": "invoke", "permissions": ["invoke"]}]
    assert body["context"]["serviceName"] == "acme_agent_tools"
    assert body["context"]["additionalInfo"] == REVIEW
    answer = {"accesses": [{"decision": "NOT_DETERMINED", "permissions": {}}]}
    assert from_ranger_multi_result(answer, [request])[0].allowed is False
