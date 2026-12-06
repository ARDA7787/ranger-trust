"""Fixed Ranger HTTP replies for the gateway and data-boundary tests."""

import json

import httpx

from warpy.ranger.pdp import RangerPdpClient

POLICY_VERSION = 7

# A fixture of expected allows, keyed by (user, service, resource, purpose).
# Other requests get Ranger's deny reply.
ALLOWS = {
    ("maya", "agent-tools", "get_claim", "v-claim-review"): 101,
    ("maya", "agent-tools", "read_documents", "v-claim-review"): 101,
    ("maya", "agent-tools", "send_summary", "v-claim-review"): 101,
    ("maya", "agent-tools", "approve_payment", "v-claim-review"): 101,
    ("dev", "agent-tools", "get_claim", "v-claim-review"): 101,
    ("dep-claims-assistant", "agent-tools", "get_claim", "v-claim-review"): 102,
    ("dep-claims-assistant", "agent-tools", "send_summary", "v-claim-review"): 102,
    ("dep-claims-assistant", "agent-tools", "approve_payment", "v-claim-review"): 102,
    ("dep-doc-specialist", "agent-tools", "get_claim", "v-claim-review"): 103,
    ("dep-doc-specialist", "agent-tools", "read_documents", "v-claim-review"): 103,
    ("mdt-nightly-quality", "agent-tools", "get_claim", "v-quality-sampling"): 104,
    ("dep-nightly-report", "agent-tools", "get_claim", "v-quality-sampling"): 105,
    ("maya", "agent-data", "claims", "v-claim-review"): 106,
    ("maya", "agent-data", "attachments", "v-claim-review"): 106,
    ("dep-claims-assistant", "agent-data", "claims", "v-claim-review"): 107,
    ("dep-doc-specialist", "agent-data", "attachments", "v-claim-review"): 107,
    ("mdt-nightly-quality", "agent-data", "claims", "v-quality-sampling"): 108,
    ("dep-nightly-report", "agent-data", "claims", "v-quality-sampling"): 107,
}
POLICY_VERSIONS = {str(policy_id): POLICY_VERSION for policy_id in ALLOWS.values()}


def ranger_reply(request: httpx.Request) -> httpx.Response:
    """Return the recorded policy metadata when the fixture request is recognized."""
    assert request.url.path == "/authz/v1/authorize"
    body = json.loads(request.content)
    service = body["context"]["serviceName"]
    access = body["access"]
    values = access["resource"]["name"].split(":", 1)[1].split("/")
    if service == "agent-tools":
        tenant, server, resource, purpose, *_ = values
        assert server == "claims" and access["action"] == "invoke"
    else:
        assert service == "agent-data" and access["action"] == "select"
        tenant, resource, purpose, *_ = values
    assert tenant == "acme"
    policy_id = ALLOWS.get((body["user"]["name"], service, resource, purpose))
    reply = {"requestId": body["requestId"], "decision": "DENY"}
    if policy_id is not None:
        reply["decision"] = "ALLOW"
        reply["permissions"] = {access["action"]: {
            "access": {"decision": "ALLOW", "policy": {"id": policy_id, "version": POLICY_VERSION}},
        }}
    return httpx.Response(200, json=reply)


def fixture_ranger() -> RangerPdpClient:
    """Connect the production client to the fixture response transport."""
    return RangerPdpClient("http://fixture-ranger", client=httpx.Client(transport=httpx.MockTransport(ranger_reply)))
