"""The narrated PRD reference scenario: ``run_demo(stack)``.

Maya and Dev share one claims-assistant deployment; Maya's run delegates to a
document specialist; a nightly job runs under a department mandate. Then:

* Maya withdraws her delegation: her fresh call, her queued call and her
  specialist are rejected, while Dev and the nightly job keep working;
* the same claim shows different masks for claim review and quality sampling;
* a high-risk payment approval needs a human approval bound to that exact call;
* the deployment is compromised: the operator suspends it and every run on it stops;
* finally, one operation is traced across the tool and data boundaries.

Each step prints one plain line (``✔`` allowed / ``✘`` denied: reason) and is
returned as a ``Step`` so the end-to-end test can assert on the outcomes.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass

from langgraph.checkpoint.memory import InMemorySaver

from warpy.reference.claims.agents import ClaimsAssistant, run_nightly_quality
from warpy.sdk import GovernedRun, GrantRequestFailed, ToolDenied
from warpy.sdk.langgraph import checkpoint_config

TENANT = "acme"
ASSISTANT = "dep-claims-assistant"
SPECIALIST = "dep-doc-specialist"
NIGHTLY = "dep-nightly-report"
MANDATE = "mdt-nightly-quality"


@dataclass
class Step:
    key: str  # stable ID for tests, e.g. "withdraw.queued"
    label: str
    allowed: bool
    reason: str = ""


class Narrator:
    """Prints step lines and remembers them."""

    def __init__(self, out: Callable[[str], None]) -> None:
        self.out = out
        self.steps: list[Step] = []

    def section(self, title: str) -> None:
        self.out(f"\n== {title}")

    def note(self, text: str) -> None:
        self.out(f"     {text}")

    def record(self, key: str, label: str, allowed: bool, reason: str = "", detail: str = "") -> None:
        self.steps.append(Step(key, label, allowed, reason))
        if allowed:
            self.out(f"  ✔ {label}")
        else:
            self.out(f"  ✘ {label}: {reason}" + (f" ({detail})" if detail else ""))

    def attempt(self, key: str, label: str, action: Callable[[], object]):
        """Run ``action``; record allowed, or denied with the warpy reason. Returns its result or None."""
        try:
            result = action()
        except ToolDenied as denied:
            self.record(key, label, False, denied.reason, denied.detail)
            return None
        except GrantRequestFailed as failed:
            self.record(key, label, False, failed.error, failed.description)
            return None
        self.record(key, label, True)
        return result


def run_demo(stack, out: Callable[[str], None] = print) -> list[Step]:
    """Run the reference scenario against a started ``warpy.stack.Stack``."""
    say = Narrator(out)
    http = stack.http
    urls = stack.urls

    def task_assertion(user: str, case_id: str) -> str:
        response = http.post(f"{urls['business']}/tasks", json={"case_id": case_id, "purpose": "claim-review"},
                             headers={"X-Demo-User": user})
        response.raise_for_status()
        return response.json()["task_assertion"]

    def start(user: str, case_id: str) -> GovernedRun:
        run = GovernedRun.start(urls["control"], urls["gateway"], TENANT, ASSISTANT, stack.deployment_key(ASSISTANT),
                                task_assertion(user, case_id))
        stack.wait_synced()
        return run

    def get_claim(run: GovernedRun, case_id: str) -> dict:
        return run.call_tool("claims/get_claim", {"case_id": case_id})

    # ------------------------------------------------------------------
    say.section("1. Maya and Dev share one claims assistant; each task gets its own grant")
    maya = start("maya", "C-184")
    say.note(f"Maya, case C-184 -> grant {maya.grant_id} on run {maya.run_id}")
    dev = start("dev", "C-200")
    say.note(f"Dev,  case C-200 -> grant {dev.grant_id} on run {dev.run_id} (same deployment {ASSISTANT})")
    nightly = GovernedRun.start_mandate(urls["control"], urls["gateway"], TENANT, NIGHTLY, stack.deployment_key(NIGHTLY), MANDATE)
    stack.wait_synced()
    say.note(f"Nightly job under mandate {MANDATE} -> grant {nightly.grant_id}")
    refused = http.post(f"{urls['business']}/tasks", json={"case_id": "C-184"}, headers={"X-Demo-User": "dev"})
    say.record("setup.dev_task_c184", "claims-system vouches for Dev on Maya's case C-184", refused.status_code == 200,
               "not_assigned" if refused.status_code == 403 else str(refused.status_code))

    # ------------------------------------------------------------------
    say.section("2. Maya's assistant reviews C-184 and delegates the documents to a specialist")
    assistant = ClaimsAssistant(maya, stack.deployment_key(SPECIALIST), after_delegate=lambda child: stack.wait_synced())
    state = say.attempt("maya.review", "Maya's assistant: get_claim -> specialist read_documents -> send_summary",
                        lambda: assistant.review("C-184"))
    specialist = assistant.children[0] if assistant.children else None
    if state:
        say.note(f"specialist child grant {specialist.grant_id} read {len(state['documents'])} documents")
        say.note(f"summary sent to adjuster-inbox: {state['summary'][:90]}...")
    if specialist is not None:
        say.attempt("specialist.get_claim", "Specialist calls get_claim (its child grant only covers read_documents)",
                    lambda: get_claim(specialist, "C-184"))
    say.attempt("dev.c184", "Dev's run reads Maya's case C-184", lambda: get_claim(dev, "C-184"))

    # ------------------------------------------------------------------
    say.section("3. Same claim, two purposes, two masks")
    review = say.attempt("mask.claim_review", "claim-review@3 reads C-184", lambda: get_claim(maya, "C-184"))
    traced_operation = None
    if review:
        traced_operation = review["_meta"]["warpy/operation_id"]
        say.note(_fields(review["structuredContent"]["claim"]))
    quality = say.attempt("mask.quality", "quality-sampling@1 reads C-184", lambda: get_claim(nightly, "C-184"))
    if quality:
        say.note(_fields(quality["structuredContent"]["claim"]))

    # ------------------------------------------------------------------
    say.section("4. A high-risk action needs an approval bound to the exact call")
    payment = {"case_id": "C-200", "amount": 3150.0}
    try:
        dev.call_tool("claims/approve_payment", payment)
        say.record("approval.first", "Dev's assistant approves the C-200 payment without approval", True)
    except ToolDenied as denied:
        say.record("approval.first", "Dev's assistant approves the C-200 payment", False, denied.reason)
        response = http.post(f"{urls['control']}/v1/approvals", json={"tenant": TENANT, "op_hash": denied.op_hash, "ttl_seconds": 600},
                             headers=stack.operator("approver"))
        response.raise_for_status()
        stack.wait_synced()
        say.note(f"approver bob approved exactly {denied.op_hash[:23]}...")
        say.attempt("approval.retry", "Same call again, now approved", lambda: dev.call_tool("claims/approve_payment", payment))

    # ------------------------------------------------------------------
    say.section("5. The nightly quality job (unattended, under its mandate)")
    report = say.attempt("nightly.report", "Nightly job samples C-184, C-185, C-200",
                         lambda: run_nightly_quality(nightly, ["C-184", "C-185", "C-200"]))
    for row in report or []:
        say.note(f"{row['case_id']}: {row['status']}, amount {row['amount']}, claimant {row['claimant_name']}")

    # ------------------------------------------------------------------
    say.section("6. Maya queues work on C-185, then withdraws her delegation")
    maya_185 = start("maya", "C-185")
    queued = ClaimsAssistant(maya_185, stack.deployment_key(SPECIALIST), after_delegate=lambda child: stack.wait_synced())
    graph = queued.graph(checkpointer=InMemorySaver(), pause_before_send=True)
    config = checkpoint_config(maya_185, "review-C-185")
    graph.invoke({"case_id": "C-185"}, config)
    say.note(f"C-185 review paused before send_summary (queued at checkpoint {config['configurable']['thread_id']})")
    withdrawn_at = time.monotonic()
    withdrawal = http.post(f"{urls['business']}/tasks/withdraw", json={}, headers={"X-Demo-User": "maya"})
    withdrawal.raise_for_status()
    say.note(f"Maya withdrew: {len(withdrawal.json()['grant_ids'])} grants revoked (with their children)")
    stack.wait_synced()
    say.note(f"both boundaries applied the revocation {1000 * (time.monotonic() - withdrawn_at):.0f} ms after the request")
    say.attempt("withdraw.fresh", "Maya's fresh call on C-184", lambda: get_claim(maya, "C-184"))
    say.attempt("withdraw.queued", "Maya's queued send_summary on C-185 resumes", lambda: graph.invoke(None, config))
    if specialist is not None:
        say.attempt("withdraw.specialist", "Maya's specialist reads C-184 documents",
                    lambda: specialist.call_tool("claims/read_documents", {"case_id": "C-184"}))
    say.attempt("withdraw.dev", "Dev's run on C-200 (same deployment)", lambda: get_claim(dev, "C-200"))
    say.attempt("withdraw.nightly", "Nightly job on C-200", lambda: get_claim(nightly, "C-200"))

    # ------------------------------------------------------------------
    say.section("7. The deployment is compromised: the operator suspends dep-claims-assistant")
    response = http.post(f"{urls['control']}/v1/deployments/{ASSISTANT}/suspend", headers=stack.operator("responder"))
    response.raise_for_status()
    stack.wait_synced()
    say.attempt("suspend.dev", "Dev's run on C-200", lambda: get_claim(dev, "C-200"))
    say.attempt("suspend.new_run", "A new run on the suspended deployment", lambda: start("dev", "C-200"))
    say.attempt("suspend.nightly", "Nightly job (other deployment) on C-184", lambda: get_claim(nightly, "C-184"))
    nightly.finish()

    # ------------------------------------------------------------------
    if traced_operation:
        say.section(f"8. Trace of operation {traced_operation}")
        _print_trace(stack, traced_operation, say)
    return say.steps


def _fields(claim: dict) -> str:
    keys = ["claimant_name", "claimant_phone", "claimant_email", "policy_number"]
    return ", ".join(f"{key}={claim.get(key)}" for key in keys)


def _print_trace(stack, operation_id: str, say: Narrator) -> None:
    """Fetch the joined evidence for one tool operation (waiting for the exporters to ship it)."""
    from warpy.stack import wait_until

    url = f"{stack.urls['control']}/v1/evidence/trace/{operation_id}"

    def fetch() -> dict:
        return stack.http.get(url, headers=stack.operator("viewer")).json()

    def complete() -> dict | None:
        trace = fetch()
        done = trace.get("decisions") and trace.get("reads") and trace.get("outcomes") and not trace.get("missing")
        return trace if done else None

    try:
        trace = wait_until(complete, timeout=15, what="the trace to reach control")
    except TimeoutError:
        trace = fetch()  # show what control has; anything absent is listed under "missing"
    for record in trace["decisions"]:
        say.note(f"[{record['boundary_id']}] {record['verdict']} {record['action']} {record.get('resource')} "
                 f"grant={record.get('grant_id')} policy={record.get('policy_version')}")
    for outcome in trace["outcomes"]:
        say.note(f"[{outcome['boundary_id']}] outcome {outcome['status']}")
    for read in trace["reads"]:
        for record in read.get("decisions", []):
            say.note(f"  [{record['boundary_id']}] {record['verdict']} {record['action']} "
                     f"masks={record.get('restrictions', {}).get('masks')}")
        for outcome in read.get("outcomes", []):
            receipt = outcome.get("receipt") or {}
            say.note(f"  [{outcome['boundary_id']}] outcome {outcome['status']} query={receipt.get('query_id')} rows={receipt.get('row_count')}")
    for missing in trace.get("missing", []):
        say.note(f"missing: {missing}")
