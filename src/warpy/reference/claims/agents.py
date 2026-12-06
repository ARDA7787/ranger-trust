"""The reference agents, as small LangGraph graphs with deterministic nodes.

There is no LLM here on purpose: the point of the reference case is the
authority flow, and deterministic nodes make the demo and the acceptance tests
repeatable. Swapping a node for an LLM call changes nothing about governance,
because every tool call still goes through ``GovernedRun.call_tool`` and is
decided by the gateway at the moment it runs.

* Claims assistant (``dep-claims-assistant``, shared by Maya and Dev):
  get_claim -> delegate to the document specialist -> summarize -> send_summary
  to the adjuster inbox.
* Document specialist (``dep-doc-specialist``): runs under a child grant
  narrowed to ``read_documents`` on one case.
* Nightly quality report (``dep-nightly-report``, mandate ``mdt-nightly-quality``):
  get_claim on a sample of cases. Its output is de-identified because the
  quality-sampling purpose masks the claimant fields at the data boundary; the
  job itself does nothing special.

Each function takes a ready GovernedRun, so tests and the demo decide how the
run was started.
"""

from collections.abc import Callable
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from warpy.sdk.client import GovernedRun

SPECIALIST_DEPLOYMENT = "dep-doc-specialist"
SUMMARY_RECIPIENT = "adjuster-inbox"


class ReviewState(TypedDict, total=False):
    case_id: str
    claim: dict
    documents: list[dict]
    summary: str
    message: dict


class SpecialistState(TypedDict, total=False):
    case_id: str
    documents: list[dict]


class QualityState(TypedDict, total=False):
    case_ids: list[str]
    claims: list[dict]
    report: list[dict]


def specialist_scope(case_id: str) -> dict:
    """The narrowed child scope: read documents of this one case, results to the agent only."""
    return {"tools": ["claims/read_documents"], "resources": [f"case:{case_id}"], "recipients": ["agent"]}


def build_doc_specialist(run: GovernedRun):
    """One-node graph: read the documents of a case under the child grant."""

    def read_documents(state: SpecialistState) -> SpecialistState:
        result = run.call_tool("claims/read_documents", {"case_id": state["case_id"]})
        return {"documents": result["structuredContent"]["documents"]}

    builder = StateGraph(SpecialistState)
    builder.add_node("read_documents", read_documents)
    builder.add_edge(START, "read_documents")
    builder.add_edge("read_documents", END)
    return builder.compile()


def summarize(claim: dict, documents: list[dict]) -> str:
    """A deterministic summary built only from what the boundaries let through (masks included)."""
    files = ", ".join(doc["filename"] for doc in documents) or "no documents"
    return (
        f"Claim {claim['case_id']} ({claim.get('status')}), amount {claim.get('amount')}, "
        f"policy {claim.get('policy_number')}, claimant {claim.get('claimant_name')} "
        f"(phone {claim.get('claimant_phone')}, email {claim.get('claimant_email')}). "
        f"{claim.get('description')} Documents reviewed: {files}."
    )


class ClaimsAssistant:
    """The shared claims assistant. ``children`` collects the specialist runs it delegated to."""

    def __init__(self, run: GovernedRun, specialist_key_pem: str, specialist_deployment: str = SPECIALIST_DEPLOYMENT,
                 after_delegate: Callable[[GovernedRun], None] | None = None):
        """``after_delegate(child)`` runs right after the child grant is issued, before the
        child calls any tool. The demo uses it to wait until the boundaries have seen
        the new grant (they learn about it through the change stream, a few ms later)."""
        self.run = run
        self.specialist_key_pem = specialist_key_pem
        self.specialist_deployment = specialist_deployment
        self.after_delegate = after_delegate
        self.children: list[GovernedRun] = []

    def graph(self, checkpointer=None, pause_before_send: bool = False):
        """Compile the graph. ``pause_before_send`` leaves the send step queued at a checkpoint."""

        def fetch_claim(state: ReviewState) -> ReviewState:
            result = self.run.call_tool("claims/get_claim", {"case_id": state["case_id"]})
            return {"claim": result["structuredContent"]["claim"]}

        def delegate_documents(state: ReviewState) -> ReviewState:
            child = self.run.delegate(self.specialist_deployment, self.specialist_key_pem, specialist_scope(state["case_id"]))
            self.children.append(child)
            if self.after_delegate is not None:
                self.after_delegate(child)
            result = build_doc_specialist(child).invoke({"case_id": state["case_id"]})
            return {"documents": result["documents"]}

        def write_summary(state: ReviewState) -> ReviewState:
            return {"summary": summarize(state["claim"], state["documents"])}

        def send(state: ReviewState) -> ReviewState:
            args = {"case_id": state["case_id"], "recipient": SUMMARY_RECIPIENT, "summary": state["summary"]}
            result = self.run.call_tool("claims/send_summary", args)
            return {"message": result["structuredContent"]}

        builder = StateGraph(ReviewState)
        builder.add_node("fetch_claim", fetch_claim)
        builder.add_node("delegate_documents", delegate_documents)
        builder.add_node("write_summary", write_summary)
        builder.add_node("send", send)
        builder.add_edge(START, "fetch_claim")
        builder.add_edge("fetch_claim", "delegate_documents")
        builder.add_edge("delegate_documents", "write_summary")
        builder.add_edge("write_summary", "send")
        builder.add_edge("send", END)
        return builder.compile(checkpointer=checkpointer, interrupt_before=["send"] if pause_before_send else None)

    def review(self, case_id: str) -> ReviewState:
        """Review one case straight through and return the final state."""
        return self.graph().invoke({"case_id": case_id})


def build_nightly_quality(run: GovernedRun):
    """Graph for the nightly quality report: fetch each sampled claim, then tabulate."""

    def fetch_claims(state: QualityState) -> QualityState:
        claims = [run.call_tool("claims/get_claim", {"case_id": case_id})["structuredContent"]["claim"]
                  for case_id in state["case_ids"]]
        return {"claims": claims}

    def tabulate(state: QualityState) -> QualityState:
        report = [
            {"case_id": c["case_id"], "status": c.get("status"), "amount": c.get("amount"),
             "claimant_name": c.get("claimant_name"), "policy_number": c.get("policy_number")}
            for c in state["claims"]
        ]
        return {"report": report}

    builder = StateGraph(QualityState)
    builder.add_node("fetch_claims", fetch_claims)
    builder.add_node("tabulate", tabulate)
    builder.add_edge(START, "fetch_claims")
    builder.add_edge("fetch_claims", "tabulate")
    builder.add_edge("tabulate", END)
    return builder.compile()


def run_nightly_quality(run: GovernedRun, case_ids: list[str]) -> list[dict]:
    """Run the nightly quality job on ``case_ids`` and return its (de-identified) report rows."""
    return build_nightly_quality(run).invoke({"case_ids": case_ids})["report"]
