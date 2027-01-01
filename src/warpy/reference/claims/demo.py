"""Run the claims scenario and report whether the observed outcomes match the PRD."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

import httpx
from langgraph.checkpoint.memory import InMemorySaver

from warpy.reference.claims.agents import (
    ASSISTANT_DEPLOYMENT,
    READER_DEPLOYMENT,
    SPECIALIST_DEPLOYMENT,
    ClaimsAssistant,
    run_nightly_quality,
    summary_arguments,
)
from warpy.sdk import GovernedRun, GrantRequestFailed, ToolDenied
from warpy.sdk.langgraph import checkpoint_config

if TYPE_CHECKING:
    from warpy.stack import Stack

TENANT = "acme"
MANDATE = "mdt-nightly-quality"
CASE = "C-184"
SECOND_CASE = "C-185"
DEV_CASE = "C-200"

EXPECTED_OUTCOMES = {
    "setup.dev_task_c184": (False, "not_assigned"),
    "maya.review": (True, ""),
    "reader.delegated": (True, ""),
    "specialist.get_claim": (False, "out_of_scope"),
    "reader.other_case": (False, "out_of_scope"),
    "dev.c184": (False, "out_of_scope"),
    "mask.claim_review": (True, ""),
    "mask.quality": (True, ""),
    "mask.values": (True, ""),
    "approval.wrong_destination": (False, "out_of_scope"),
    "policy.payout": (False, "out_of_scope"),
    "policy.export": (False, "out_of_scope"),
    "approval.first": (False, "approval_required"),
    "approval.changed_arguments": (False, "approval_required"),
    "approval.retry": (True, ""),
    "nightly.report": (True, ""),
    "withdraw.queued_setup": (True, ""),
    "withdraw.fresh": (False, "grant_inactive"),
    "withdraw.queued": (False, "grant_inactive"),
    "withdraw.specialist": (False, "grant_inactive"),
    "withdraw.reader": (False, "grant_inactive"),
    "withdraw.maya_same_case": (True, ""),
    "withdraw.maya_other_case": (True, ""),
    "withdraw.dev": (True, ""),
    "withdraw.nightly": (True, ""),
    "suspend.maya": (False, "grant_inactive"),
    "suspend.dev": (False, "grant_inactive"),
    "suspend.new_run": (False, "unauthorized_client"),
    "suspend.nightly": (False, "grant_inactive"),
    "evidence.linked": (True, ""),
    "cutover.legacy_before": (True, ""),
    "cutover.legacy_after": (False, "credential_retired"),
}


@dataclass
class Step:
    key: str
    label: str
    allowed: bool
    reason: str = ""


def demo_failures(steps: list[Step]) -> list[str]:
    """Report missing, duplicate, or unexpected required outcomes for CI and the CLI."""
    observed: dict[str, tuple[bool, str]] = {}
    failures = []
    for step in steps:
        if step.key in observed:
            failures.append(f"{step.key} was reported twice")
        observed[step.key] = (step.allowed, step.reason)
    for key, expected in EXPECTED_OUTCOMES.items():
        actual = observed.get(key)
        if actual is None:
            failures.append(f"{key} did not run")
        elif actual != expected:
            failures.append(f"{key}: expected {expected}, got {actual}")
    return failures


class Narrator:
    """Print and retain the outcomes that drive the acceptance checks."""

    def __init__(self, out: Callable[[str], None]) -> None:
        self.out = out
        self.steps: list[Step] = []

    def section(self, title: str) -> None:
        self.out(f"\n== {title}")

    def note(self, text: str) -> None:
        self.out(f"     {text}")

    def record(self, key: str, label: str, allowed: bool, reason: str = "") -> None:
        self.steps.append(Step(key, label, allowed, reason))
        self.out(f"  ✔ {label}" if allowed else f"  ✘ {label}: {reason}")

    def attempt[Result](self, key: str, label: str, action: Callable[[], Result]) -> Result | None:
        """Run a step and record its decision without losing the structured result."""
        try:
            result = action()
        except ToolDenied as denied:
            self.record(key, label, False, denied.reason)
            return None
        except GrantRequestFailed as failed:
            self.record(key, label, False, failed.error)
            return None
        self.record(key, label, True)
        return result


def _demo_identity_headers(http: httpx.Client) -> dict[str, dict[str, str]]:
    """Authenticate the seeded CI users when the stack uses its Keycloak realm."""
    issuer = os.environ.get("WARPY_KEYCLOAK_ISSUER", "").rstrip("/")
    if not issuer:
        return {user: {"X-Demo-User": user} for user in ("maya", "dev")}
    headers = {}
    for user in ("maya", "dev"):
        password = os.environ.get(f"WARPY_DEMO_{user.upper()}_PASSWORD")
        if not password:
            raise ValueError(f"set WARPY_DEMO_{user.upper()}_PASSWORD for the seeded Keycloak user")
        response = http.post(f"{issuer}/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": os.environ.get("WARPY_KEYCLOAK_CLIENT_ID", "claims-system"),
            "scope": "openid", "username": user, "password": password,
        })
        response.raise_for_status()
        headers[user] = {"Authorization": f"Bearer {response.json()['id_token']}"}
    return headers


def run_demo(stack: Stack, out: Callable[[str], None] = print) -> list[Step]:
    """Run the reference scenario against the started Ranger and Trino stack."""
    say = Narrator(out)
    http, urls = stack.http, stack.urls
    identities = _demo_identity_headers(http)
    control, gateway = urls["control"], urls["gateway"]
    key = stack.deployment_key(ASSISTANT_DEPLOYMENT)

    def start(user: str, case_id: str, purpose: str = "claim-review") -> GovernedRun:
        response = http.post(f"{urls['business']}/tasks", json={"case_id": case_id, "purpose": purpose},
                             headers=identities[user])
        response.raise_for_status()
        run = GovernedRun.start(control, gateway, TENANT, ASSISTANT_DEPLOYMENT, key, response.json()["task_assertion"], http=http)
        stack.wait_synced()
        return run

    def get_claim(run: GovernedRun, case_id: str) -> dict:
        return run.call_tool("claims/get_claim", {"case_id": case_id})

    say.section("Maya, Dev and the nightly mandate share one deployment")
    maya, other_maya, dev = start("maya", CASE), start("maya", SECOND_CASE), start("dev", DEV_CASE)
    nightly = GovernedRun.start_mandate(control, gateway, TENANT, ASSISTANT_DEPLOYMENT, key, MANDATE, http=http)
    stack.wait_synced()
    refused = http.post(f"{urls['business']}/tasks", json={"case_id": CASE}, headers=identities["dev"])
    say.record("setup.dev_task_c184", "Dev requests task authority for Maya's case", refused.is_success,
               "not_assigned" if refused.status_code == 403 else str(refused.status_code))

    say.section("Maya prepares a review with a specialist and its own reader")
    assistant = ClaimsAssistant(
        maya, stack.deployment_key(SPECIALIST_DEPLOYMENT), stack.deployment_key(READER_DEPLOYMENT),
        after_delegate=lambda _: stack.wait_synced(),
    )
    graph = assistant.graph(checkpointer=InMemorySaver(), pause_before_send=True)
    review_config = checkpoint_config(maya, "prepare-review")
    state = say.attempt("maya.review", "Read the claim and its documents and prepare a summary",
                        lambda: graph.invoke({"case_id": CASE}, review_config))
    specialist = assistant.children[0] if assistant.children else None
    reader = assistant.readers[0] if assistant.readers else None
    if specialist and reader:
        response = http.get(f"{control}/v1/grants/{reader.grant_id}", headers=stack.operator("viewer"))
        response.raise_for_status()
        linked = response.json()["parent_id"] == specialist.grant_id
        say.record("reader.delegated", "The reader has its own child grant", linked, "" if linked else "grant_tree_mismatch")
        say.attempt("specialist.get_claim", "The specialist attempts to read the full claim", lambda: get_claim(specialist, CASE))
        say.attempt("reader.other_case", "The reader attempts to read documents from a different case",
                    lambda: reader.call_tool("claims/read_documents", {"case_id": SECOND_CASE}))
    say.attempt("dev.c184", "Dev attempts to read Maya's case", lambda: get_claim(dev, CASE))

    say.section("Ranger masks the same case differently for the same person")
    review = say.attempt("mask.claim_review", "Maya reads the case under claim review", lambda: get_claim(maya, CASE))
    quality = start("maya", CASE, "quality-sampling")
    sample = say.attempt("mask.quality", "Maya reads the case under quality sampling", lambda: get_claim(quality, CASE))
    if review and sample:
        review_row = review["structuredContent"]["claim"]
        quality_row = sample["structuredContent"]["claim"]
        masked = (
            review_row["claimant_name"] == "Ana Ruiz" and review_row["claimant_phone"] == "***0142"
            and review_row["claimant_email"] == "***"
            and all(quality_row[field] == "***" for field in ("claimant_name", "claimant_phone", "claimant_email", "policy_number"))
            and review_row["case_id"] == quality_row["case_id"] == CASE and maya.subject == quality.subject
        )
        say.record("mask.values", "Ranger applied the expected purpose-specific masks", masked, "" if masked else "mask_mismatch")

    say.section("Case review permits an approved summary to its own workspace")
    if state:
        args = summary_arguments(CASE, state["summary"])
        say.attempt("approval.wrong_destination", "Maya attempts to send to a different case workspace",
                    lambda: maya.call_tool("claims/send_summary", args | {"recipient": f"case-workspace:{SECOND_CASE}"}))
        _approve_summary(stack, say, maya, args, lambda: graph.invoke(None, review_config))
    say.attempt("policy.payout", "Maya attempts a payout", lambda: maya.call_tool("claims/approve_payment", {"case_id": CASE, "amount": 1}))
    say.attempt("policy.export", "Maya attempts a claim export",
                lambda: maya.call_tool("claims/export_case", {"case_id": CASE, "recipient": f"case-workspace:{CASE}"}))

    say.section("The nightly schedule reads only its approved sample")
    say.attempt("nightly.report", "The nightly mandate produces its report",
                lambda: run_nightly_quality(nightly, [CASE, SECOND_CASE, DEV_CASE]))

    say.section("Maya withdraws her claim-review delegation for C-184")
    queued_config = checkpoint_config(maya, "queued-review")
    say.attempt("withdraw.queued_setup", "Queue another summary before dispatch",
                lambda: graph.invoke({"case_id": CASE}, queued_config))
    response = http.post(f"{urls['business']}/tasks/withdraw", json={"case_id": CASE}, headers=identities["maya"])
    response.raise_for_status()
    say.note(f"Control revoked {len(response.json()['grant_ids'])} grants")
    stack.wait_synced()
    say.attempt("withdraw.fresh", "Maya starts new work on the withdrawn case", lambda: get_claim(maya, CASE))
    say.attempt("withdraw.queued", "Maya's queued summary resumes", lambda: graph.invoke(None, queued_config))
    if specialist and reader:
        say.attempt("withdraw.specialist", "The specialist's child grant is used after withdrawal",
                    lambda: specialist.call_tool("claims/read_documents", {"case_id": CASE}))
        say.attempt("withdraw.reader", "The reader's grandchild grant is used after withdrawal",
                    lambda: reader.call_tool("claims/read_documents", {"case_id": CASE}))
    say.attempt("withdraw.maya_same_case", "Maya reads the same case under her independent quality-sampling grant",
                lambda: get_claim(quality, CASE))
    say.attempt("withdraw.maya_other_case", "Maya reads under her independent grant for C-185",
                lambda: get_claim(other_maya, SECOND_CASE))
    say.attempt("withdraw.dev", "Dev reads under his own grant", lambda: get_claim(dev, DEV_CASE))
    say.attempt("withdraw.nightly", "The independent nightly mandate keeps working", lambda: get_claim(nightly, DEV_CASE))

    say.section("Suspending the shared deployment stops the remaining runs")
    response = http.post(f"{control}/v1/deployments/{ASSISTANT_DEPLOYMENT}/suspend", headers=stack.operator("responder"))
    response.raise_for_status()
    stack.wait_synced()
    say.attempt("suspend.maya", "Maya's independent case grant is used after suspension", lambda: get_claim(other_maya, SECOND_CASE))
    say.attempt("suspend.dev", "Dev's grant is used after suspension", lambda: get_claim(dev, DEV_CASE))
    say.attempt("suspend.new_run", "Start a run on the suspended deployment", lambda: start("dev", DEV_CASE))
    say.attempt("suspend.nightly", "The nightly grant is used after suspension", lambda: get_claim(nightly, CASE))

    if review:
        say.section("Gateway decisions link to a Trino query receipt")
        _trace(stack, say, review["_meta"]["warpy/operation_id"])
    _cutover(stack, say)
    return say.steps


def _approve_summary(stack: Stack, say: Narrator, maya: GovernedRun, args: dict[str, str], send: Callable[[], dict]) -> None:
    try:
        maya.call_tool("claims/send_summary", args)
    except ToolDenied as denied:
        say.record("approval.first", "Send the summary before approval", False, denied.reason)
        if denied.reason != "approval_required" or not denied.op_hash:
            return
        response = stack.http.post(f"{stack.urls['control']}/v1/approvals",
                                   json={"tenant": TENANT, "op_hash": denied.op_hash, "ttl_seconds": 600},
                                   headers=stack.operator("approver"))
        response.raise_for_status()
        stack.wait_synced()
        say.attempt("approval.changed_arguments", "Change the approved summary text",
                    lambda: maya.call_tool("claims/send_summary", args | {"summary": args["summary"] + " Changed."}))
        say.attempt("approval.retry", "Send the exact approved summary", send)
    else:
        say.record("approval.first", "Send the summary before approval", True)


def _trace(stack: Stack, say: Narrator, operation_id: str) -> None:
    """Wait for the exporter and require a confirmed data decision and Trino query ID."""
    from warpy.stack import wait_until

    def receipt() -> dict | None:
        response = stack.http.get(f"{stack.urls['control']}/v1/evidence/trace/{operation_id}", headers=stack.operator("viewer"))
        if response.status_code == 404:
            return None
        response.raise_for_status()
        trace = response.json()
        if not trace["decisions"] or trace["missing"]:
            return None
        for read in trace["reads"]:
            for outcome in read["outcomes"]:
                record = outcome.get("receipt") or {}
                if outcome["status"] == "confirmed" and record.get("parent_operation_id") == operation_id and record.get("query_id"):
                    return record
        return None

    try:
        confirmed = wait_until(receipt, timeout=15, what="the linked Trino receipt")
    except TimeoutError:
        say.record("evidence.linked", "A gateway decision links to a confirmed Trino read", False, "missing_receipt")
    else:
        say.record("evidence.linked", "A gateway decision links to a confirmed Trino read", True)
        say.note(f"Trino query {confirmed['query_id']} returned {confirmed['row_count']} row(s)")


def _cutover(stack: Stack, say: Narrator) -> None:
    say.section("Retire the reference shared credential")
    data = stack.urls["data"]
    route = f"{data}/legacy/claims/{CASE}"
    credential = {"X-Claims-Api-Key": stack.shared_api_key}
    before = stack.http.get(route, headers=credential)
    say.record("cutover.legacy_before", "The old credential reaches the enumerated legacy route", before.is_success,
               "" if before.is_success else str(before.status_code))
    response = stack.http.post(f"{data}/admin/cutover", headers=stack.operator("responder"))
    response.raise_for_status()
    after = stack.http.get(route, headers=credential)
    say.record("cutover.legacy_after", "The old credential reaches the route after cutover", after.is_success,
               "credential_retired" if after.status_code == 401 else str(after.status_code))
