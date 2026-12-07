"""The reference agents, as small LangGraph graphs with deterministic nodes.

There is no LLM here on purpose: the point of the reference case is the
authority flow, and deterministic nodes make the demo and the acceptance tests
repeatable. Swapping a node for an LLM call changes nothing about governance,
because every tool call still goes through ``GovernedRun.call_tool`` and is
decided by the gateway at the moment it runs.

* Claims assistant prepares a summary after reading a claim and asking a
  specialist for its documents. The approved summary goes to that case's workspace.
* The specialist delegates document access to a separate reader. Both grants
  cover a single case and the reader cannot delegate.
* The nightly report uses the same deployment under its own mandate. Ranger
  masks claimant information at the data boundary.

Each function takes a ready GovernedRun, so tests and the demo decide how the
run was started.
"""

from collections.abc import Callable
from typing import TypedDict

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from warpy.sdk.client import GovernedRun

ASSISTANT_DEPLOYMENT = "dep-claims-assistant"
SPECIALIST_DEPLOYMENT = "dep-doc-specialist"
READER_DEPLOYMENT = "dep-claim-reader"


class ReviewState(TypedDict, total=False):
    case_id: str
    claim: dict
    documents: list[dict]
    summary: str
    message: dict


class QualityState(TypedDict, total=False):
    case_ids: list[str]
    claims: list[dict]
    report: list[dict]


def reader_scope(case_id: str) -> dict:
    """Read only documents for this case and return them only to the caller."""
    return {"tools": ["claims/read_documents"], "resources": [f"case:{case_id}"], "recipients": ["agent"]}


def specialist_scope(case_id: str) -> dict:
    """Allow the specialist to hand the same narrow read to one reader."""
    return {**reader_scope(case_id), "can_delegate": True, "max_depth": 1, "max_children": 1}


def summary_arguments(case_id: str, summary: str) -> dict[str, str]:
    """The immutable arguments shared by approval and execution of a summary."""
    return {"case_id": case_id, "recipient": f"case-workspace:{case_id}", "summary": summary}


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
    """The shared claims assistant and the specialist and reader runs launched for it."""

    def __init__(
        self, run: GovernedRun, specialist_key_pem: str, reader_key_pem: str, *,
        after_delegate: Callable[[GovernedRun], None] | None = None,
    ) -> None:
        """The callback lets the demo wait for replicas after each delegation."""
        self.run = run
        self.specialist_key_pem = specialist_key_pem
        self.reader_key_pem = reader_key_pem
        self.after_delegate = after_delegate
        self.children: list[GovernedRun] = []
        self.readers: list[GovernedRun] = []

    def graph(
        self, checkpointer: BaseCheckpointSaver | None = None, pause_before_send: bool = False
    ) -> CompiledStateGraph:
        """Compile the graph. ``pause_before_send`` leaves the send step queued at a checkpoint."""

        def fetch_claim(state: ReviewState) -> ReviewState:
            result = self.run.call_tool("claims/get_claim", {"case_id": state["case_id"]})
            return {"claim": result["structuredContent"]["claim"]}

        def delegate_documents(state: ReviewState) -> ReviewState:
            case_id = state["case_id"]
            specialist = self.run.delegate(SPECIALIST_DEPLOYMENT, self.specialist_key_pem, specialist_scope(case_id))
            self.children.append(specialist)
            if self.after_delegate is not None:
                self.after_delegate(specialist)
            reader = specialist.delegate(READER_DEPLOYMENT, self.reader_key_pem, reader_scope(case_id))
            self.readers.append(reader)
            if self.after_delegate is not None:
                self.after_delegate(reader)
            result = reader.call_tool("claims/read_documents", {"case_id": case_id})
            return {"documents": result["structuredContent"]["documents"]}

        def write_summary(state: ReviewState) -> ReviewState:
            return {"summary": summarize(state["claim"], state["documents"])}

        def send(state: ReviewState) -> ReviewState:
            args = summary_arguments(state["case_id"], state["summary"])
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


def build_nightly_quality(run: GovernedRun) -> CompiledStateGraph:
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
