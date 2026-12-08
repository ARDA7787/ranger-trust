"""Evidence commands: trace one operation end to end, export, verify chains, sign checkpoints and inspect anomalies.

`warpy trace` is how an operator answers "what happened, under whose authority?":
the tool decision at the gateway, each data read it caused at the data boundary,
their outcomes and receipts, and (most important) what is MISSING. A gap is
shown, never hidden: an allowed operation with no final outcome is listed.
"""

import json
from pathlib import Path
from typing import Any

import typer

from warpy.cli.client import get_settings
from warpy.cli.output import FAIL_MARK, OK_MARK, fail, join, print_json, print_table, when

# Outcome statuses that close an operation (anything else is still open).
FINAL_STATUSES = {"confirmed", "failed", "outcome_unknown"}


# ----- pure rendering (unit-tested directly) -----


def decision_lines(record: dict[str, Any], indent: str) -> list[str]:
    """Two or three lines for one DecisionRecord: verdict, authority, restrictions."""
    allowed = record.get("verdict") == "allow"
    boundary = f"{record.get('boundary')} {record.get('boundary_id')}"
    observe = "  (observe mode: NOT enforced)" if record.get("enforced") is False else ""
    lines = [
        f"{indent}{OK_MARK if allowed else FAIL_MARK} {'ALLOW' if allowed else 'DENY'}  {record.get('action')}"
        f"  [{boundary}]  reason: {record.get('reason')}{observe}"
    ]
    purpose = f"{record.get('purpose')}@{record.get('purpose_version')}" if record.get("purpose") else "-"
    lines.append(
        f"{indent}    subject {record.get('subject') or '-'} · deployment {record.get('deployment_id') or '-'}"
        f" · run {record.get('run_id') or '-'} · grant {record.get('grant_id') or '-'} · purpose {purpose}"
    )
    lines.append(
        f"{indent}    resource {record.get('resource') or '-'} · recipient {record.get('recipient') or '-'}"
        f" · policy {record.get('policy_version') or '-'} · decided {when(record.get('decided_at'))}"
    )
    restrictions = record.get("restrictions") or {}
    if restrictions:
        lines.append(f"{indent}    restrictions {json.dumps(restrictions, sort_keys=True, separators=(',', ':'))}")
    return lines


def outcome_text(outcome: dict[str, Any]) -> str:
    """'confirmed (query q_1, 1 row)' style summary of one Outcome."""
    text = outcome.get("status", "?")
    receipt = outcome.get("receipt") or {}
    details = []
    if receipt.get("query_id"):
        details.append(f"query {receipt['query_id']}")
    if receipt.get("row_count") is not None:
        details.append(f"{receipt['row_count']} row(s)")
    if receipt.get("masked_fields"):
        details.append(f"masked {join(receipt['masked_fields'])}")
    if details:
        text += f" ({', '.join(details)})"
    return text


def trace_lines(trace: dict[str, Any], indent: str = "") -> list[str]:
    """Render GET /v1/evidence/trace/{op}: decisions, outcomes, nested reads, then MISSING."""
    operation_id = trace.get("operation_id")
    lines = [f"{indent}operation {operation_id}"]
    decisions = sorted(trace.get("decisions") or [], key=lambda r: r.get("decided_at") or 0)
    if not decisions:
        lines.append(f"{indent}  {FAIL_MARK} no decision record for this operation")
    for record in decisions:
        lines.extend(decision_lines(record, indent + "  "))
    outcomes = sorted(trace.get("outcomes") or [], key=lambda o: o.get("at") or 0)
    if outcomes:
        lines.append(f"{indent}    outcomes: " + " → ".join(outcome_text(o) for o in outcomes))
    reads = trace.get("reads") or []
    for index, read in enumerate(reads):
        last = index == len(reads) - 1
        lines.append(f"{indent}  {'└─' if last else '├─'} data read")
        lines.extend(trace_lines(read, indent + ("     " if last else "  │  ")))
    # The top-level trace's `missing` already covers the nested reads (CONTRACTS §4).
    if indent == "":
        missing = trace.get("missing") or []
        lines.append("")
        if missing:
            lines.append("MISSING")
            lines.extend(f"  {FAIL_MARK} {item}" for item in missing)
        else:
            lines.append(f"MISSING: none {OK_MARK} (every allowed operation has a final outcome)")
    return lines


# ----- commands -----


def trace(ctx: typer.Context, operation_id: str = typer.Argument(..., help="Tool or read operation ID (op_...).")) -> None:
    """Reconstruct one operation: tool decision → data reads → outcomes/receipts, plus what is missing."""
    settings = get_settings(ctx)
    result = settings.client().get(f"/v1/evidence/trace/{operation_id}")
    if settings.json_output:
        print_json(result)
        return
    typer.echo("\n".join(trace_lines(result)))


def export(
    ctx: typer.Context,
    out: Path = typer.Option(None, "--out", help="Write the export to this file (default: stdout)."),
) -> None:
    """Export the tenant's evidence (records, outcomes, checkpoints, public key) as JSON."""
    settings = get_settings(ctx)
    bundle = settings.client().get("/v1/evidence/export", {"tenant": settings.tenant})
    text = json.dumps(bundle, indent=2, sort_keys=True)
    if out is None:
        typer.echo(text)
        return
    out.write_text(text + "\n")
    typer.echo(
        f"wrote {out}: {len(bundle.get('records') or [])} records, {len(bundle.get('outcomes') or [])} outcomes, "
        f"{len(bundle.get('checkpoints') or [])} checkpoints"
    )


def verify(ctx: typer.Context) -> None:
    """Verify every evidence hash chain and checkpoint. Exit 1 if anything is broken."""
    settings = get_settings(ctx)
    result = settings.client().get("/v1/evidence/verify", {"tenant": settings.tenant})
    if settings.json_output:
        print_json(result)
    elif result.get("ok"):
        typer.echo(f"{OK_MARK} evidence intact for tenant {settings.tenant}")
    else:
        typer.echo(f"{FAIL_MARK} evidence problems for tenant {settings.tenant}:")
        for problem in result.get("problems") or ["(control reported not ok without details)"]:
            typer.echo(f"  - {problem}")
    if not result.get("ok"):
        raise typer.Exit(1)


def checkpoint(ctx: typer.Context) -> None:
    """Sign the evidence store's current chain head (Ed25519) so later tampering is detectable."""
    settings = get_settings(ctx)
    result = settings.client("responder").post("/v1/evidence/checkpoints")
    if not result:
        fail("control returned an empty checkpoint")
    if settings.json_output:
        print_json(result)
        return
    typer.echo(f"checkpoint {result.get('checkpoint_id')}")
    typer.echo(f"  records    {result.get('count')}")
    typer.echo(f"  head hash  {result.get('head_hash')}")
    typer.echo(f"  signed at  {when(result.get('signed_at'))}")


def anomalies(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run", help="Only anomalies for this run."),
) -> None:
    """List recorded behavior anomalies for the selected tenant."""
    settings = get_settings(ctx)
    records = settings.client().get("/v1/anomalies", {"tenant": settings.tenant, "run_id": run_id})
    if settings.json_output:
        print_json(records)
        return
    print_table(
        ["COMMITTED", "ID", "RUN", "BOUNDARY", "RULE", "OBSERVED", "LIMIT", "ACTION"],
        [
            [when(record["committed_at"]), record["anomaly_id"], record["run_id"], record["boundary_id"],
             record["rule"], str(record["observed"]), str(record["threshold"]), record["action_taken"]]
            for record in records
        ],
        f"No behavior anomalies for tenant {settings.tenant}.",
    )
