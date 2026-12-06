"""Grant commands: list, tree, blast-radius preview, revoke, withdraw, suspend/resume, acks, approvals.

These are the incident-response commands. Each one maps to one control endpoint
(CONTRACTS §4 "Grants, approvals, revocation" and "Registry"), acts with the
least role it needs (viewer to look, responder to revoke or suspend, approver to
approve), and prints something an operator can paste into an incident ticket.
"""

import time
from typing import Any

import typer

from warpy.cli.client import ControlClient, CliSettings, get_settings
from warpy.cli.output import FAIL_MARK, OK_MARK, ago, join, print_json, print_table, when

# PRD target: every managed boundary rejects within 30 s of the durable revocation.
REVOCATION_TARGET_SECONDS = 30.0


# ----- pure rendering (unit-tested directly) -----


def scope_summary(scope: dict[str, Any]) -> str:
    """One-line summary of a Scope: tools | resources | recipients | delegation."""
    delegation = f"delegate depth<={scope.get('max_depth', 0)}" if scope.get("can_delegate") else "no delegation"
    return (
        f"tools {join(scope.get('tools'))} | resources {join(scope.get('resources'))} | "
        f"recipients {join(scope.get('recipients'))} | {delegation}"
    )


def grant_status(grant: dict[str, Any], now: float) -> str:
    """'active', 'revoked', or 'expired' (an active grant past its expiry is shown as expired)."""
    status = grant.get("status", "?")
    if status == "active" and grant.get("expires_at") is not None and grant["expires_at"] <= now:
        return "expired"
    return status


def grant_tree_lines(tree: dict[str, Any], now: float | None = None) -> list[str]:
    """Render GET /v1/grants/{id}/tree as an indented tree, two lines per grant."""
    now = time.time() if now is None else now
    lines: list[str] = []

    def walk(node: dict[str, Any], prefix: str, child_prefix: str) -> None:
        grant = node["grant"]
        status = grant_status(grant, now)
        lines.append(
            f"{prefix}{grant['grant_id']}  [{status.upper()}]  subject {grant.get('subject')}"
            f"  deployment {grant.get('deployment_id')}  run {grant.get('run_id')}"
            f"  purpose {grant.get('purpose')}@{grant.get('purpose_version')}"
        )
        lines.append(f"{child_prefix}  scope: {scope_summary(grant.get('scope') or {})}  expires {ago(grant.get('expires_at'), now)}")
        children = node.get("children") or []
        for index, child in enumerate(children):
            last = index == len(children) - 1
            walk(child, child_prefix + ("└─ " if last else "├─ "), child_prefix + ("   " if last else "│  "))

    walk(tree, "", "")
    return lines


def ack_rows(revocation: dict[str, Any], now: float | None = None) -> tuple[list[list[Any]], bool]:
    """Rows for `warpy acks` and whether every boundary acked within the 30 s target.

    A boundary that has not acked counts as a miss: we cannot claim it enforces
    the revocation (fail closed), whatever the elapsed time.
    """
    now = time.time() if now is None else now
    committed_at = revocation.get("committed_at")
    rows = []
    all_ok = bool(revocation.get("boundaries"))
    for boundary in revocation.get("boundaries") or []:
        latency_ms = boundary.get("latency_ms")
        if boundary.get("acked"):
            within = latency_ms is not None and latency_ms <= REVOCATION_TARGET_SECONDS * 1000
            state = f"{OK_MARK} acked" if within else f"{FAIL_MARK} late"
            latency = f"{latency_ms:.0f} ms" if latency_ms is not None else "-"
        else:
            within = False
            waited = now - committed_at if committed_at is not None else 0.0
            overdue = waited > REVOCATION_TARGET_SECONDS
            state = f"{FAIL_MARK} overdue" if overdue else "… pending"
            latency = f"> {waited * 1000:.0f} ms"
        all_ok = all_ok and within
        rows.append([boundary.get("boundary_id"), state, when(boundary.get("acked_at")), latency])
    return rows, all_ok


# ----- commands -----


def grant_ls(
    ctx: typer.Context,
    subject: str = typer.Option(None, help="Only grants whose subject is this principal (or mandate:<id>)."),
    status: str = typer.Option(None, help="active | revoked"),
    deployment: str = typer.Option(None, help="Only grants held by this deployment."),
) -> None:
    """List grants for the tenant."""
    settings = get_settings(ctx)
    grants = settings.client().get(
        "/v1/grants",
        {"tenant": settings.tenant, "subject": subject, "status": status, "deployment_id": deployment},
    )
    if settings.json_output:
        print_json(grants)
        return
    now = time.time()
    rows = [
        [
            g.get("grant_id"),
            g.get("parent_id"),
            g.get("subject"),
            g.get("deployment_id"),
            g.get("run_id"),
            f"{g.get('purpose')}@{g.get('purpose_version')}",
            grant_status(g, now),
            ago(g.get("expires_at"), now),
        ]
        for g in grants
    ]
    print_table(["GRANT", "PARENT", "SUBJECT", "DEPLOYMENT", "RUN", "PURPOSE", "STATUS", "EXPIRES"], rows, "no grants")


def grant_tree(ctx: typer.Context, grant_id: str = typer.Argument(..., help="Grant ID (any node; shows it and its descendants).")) -> None:
    """Show a grant and every delegated descendant as a tree."""
    settings = get_settings(ctx)
    tree = settings.client().get(f"/v1/grants/{grant_id}/tree")
    if settings.json_output:
        print_json(tree)
        return
    typer.echo("\n".join(grant_tree_lines(tree)))


def _print_blast_radius(preview: dict[str, Any]) -> None:
    for key in ("grants", "runs", "deployments", "subjects"):
        values = sorted(preview.get(key) or [])
        typer.echo(f"{key:<12} {len(values):>3}  {join(values)}")


def preview_revoke(ctx: typer.Context, grant_id: str = typer.Argument(..., help="Grant to (hypothetically) revoke.")) -> None:
    """Show what revoking a grant would affect. Nothing changes."""
    settings = get_settings(ctx)
    preview = settings.client().get(f"/v1/grants/{grant_id}/preview-revoke")
    if settings.json_output:
        print_json(preview)
        return
    typer.echo(f"Revoking {grant_id} would cut off (dry run, nothing changed):")
    _print_blast_radius(preview)


def suspend_blast_radius(client: ControlClient, tenant: str, deployment_id: str) -> dict[str, list[str]]:
    """What suspending a deployment would stop, computed from read-only endpoints.

    Control has no preview-suspend endpoint, so we combine: the deployment's
    active runs, plus the revoke preview of each active grant it holds (a
    suspended deployment makes those grants and all their descendants unusable).
    """
    radius: dict[str, set[str]] = {"grants": set(), "runs": set(), "deployments": {deployment_id}, "subjects": set()}
    runs = client.get("/v1/runs", {"tenant": tenant, "deployment_id": deployment_id})
    radius["runs"].update(r["run_id"] for r in runs if r.get("status") == "active")
    grants = client.get("/v1/grants", {"tenant": tenant, "deployment_id": deployment_id, "status": "active"})
    for grant in grants:
        preview = client.get(f"/v1/grants/{grant['grant_id']}/preview-revoke")
        for key in radius:
            radius[key].update(preview.get(key) or [])
    return {key: sorted(values) for key, values in radius.items()}


def preview_suspend(ctx: typer.Context, deployment_id: str = typer.Argument(..., help="Deployment to (hypothetically) suspend.")) -> None:
    """Show what suspending a deployment would affect. Nothing changes."""
    settings = get_settings(ctx)
    radius = suspend_blast_radius(settings.client(), settings.tenant, deployment_id)
    if settings.json_output:
        print_json(radius)
        return
    typer.echo(f"Suspending {deployment_id} would stop (dry run, nothing changed):")
    _print_blast_radius(radius)


def _print_revocation(settings: CliSettings, result: dict[str, Any] | None) -> None:
    if settings.json_output:
        print_json(result)
        return
    result = result or {}
    if result.get("revocation_id"):
        typer.echo(f"revocation   {result['revocation_id']}  (seq {result.get('seq')}, committed {when(result.get('committed_at'))})")
    grant_ids = result.get("grant_ids") or []
    typer.echo(f"revoked      {len(grant_ids)} grant(s): {join(grant_ids)}")
    if result.get("revocation_id"):
        typer.echo(f"next         warpy acks {result['revocation_id']}   # did every boundary apply it?")


def revoke(
    ctx: typer.Context,
    grant_id: str = typer.Argument(..., help="Grant to revoke (its descendants are revoked too)."),
    reason: str = typer.Option(..., "--reason", help="Why (recorded with the revocation)."),
) -> None:
    """Revoke a grant and, in the same transaction, all its descendants."""
    settings = get_settings(ctx)
    result = settings.client("responder").post(f"/v1/grants/{grant_id}/revoke", {"reason": reason})
    _print_revocation(settings, result)


def withdraw(
    ctx: typer.Context,
    principal: str = typer.Argument(..., help="Person whose delegation is withdrawn, e.g. maya."),
    purpose: str = typer.Option(None, help="Only grants for this purpose."),
    resource: str = typer.Option(None, help="Only grants covering this resource, e.g. case:C-184."),
    reason: str = typer.Option("delegation withdrawn", help="Why (recorded with the revocation)."),
) -> None:
    """Withdraw a person's delegation: revoke their matching root grants and trees."""
    settings = get_settings(ctx)
    body = {"reason": reason, "purpose": purpose, "resource": resource}
    result = settings.client("responder").post(f"/v1/subjects/{principal}/revoke", {k: v for k, v in body.items() if v is not None})
    _print_revocation(settings, result)


def _state_change(ctx: typer.Context, path: str, label: str) -> None:
    settings = get_settings(ctx)
    result = settings.client("responder").post(path)
    if settings.json_output:
        print_json(result)
    else:
        typer.echo(label)


def suspend_deployment(ctx: typer.Context, deployment_id: str = typer.Argument(...)) -> None:
    """Suspend a deployment and all its active runs (e.g. it is compromised)."""
    _state_change(ctx, f"/v1/deployments/{deployment_id}/suspend", f"deployment {deployment_id} suspended (its active runs too)")


def suspend_run(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    """Suspend one run."""
    _state_change(ctx, f"/v1/runs/{run_id}/suspend", f"run {run_id} suspended")


def suspend_mandate(ctx: typer.Context, mandate_id: str = typer.Argument(...)) -> None:
    """Suspend a mandate; its grants are revoked."""
    _state_change(ctx, f"/v1/mandates/{mandate_id}/suspend", f"mandate {mandate_id} suspended (its grants revoked)")


def resume_deployment(ctx: typer.Context, deployment_id: str = typer.Argument(...)) -> None:
    """Resume a suspended deployment (revoked grants stay revoked)."""
    _state_change(ctx, f"/v1/deployments/{deployment_id}/resume", f"deployment {deployment_id} resumed")


def resume_mandate(ctx: typer.Context, mandate_id: str = typer.Argument(...)) -> None:
    """Resume a suspended mandate (new grants can be issued; old ones stay revoked)."""
    _state_change(ctx, f"/v1/mandates/{mandate_id}/resume", f"mandate {mandate_id} resumed")


def acks(
    ctx: typer.Context,
    revocation_id: str = typer.Argument(..., help="Revocation ID printed by `warpy revoke`."),
    wait: float = typer.Option(0.0, help="Poll up to this many seconds until every boundary has acked."),
) -> None:
    """Show which boundaries applied a revocation, and how fast. Exit 1 unless all acked within 30 s."""
    settings = get_settings(ctx)
    client = settings.client()
    deadline = time.time() + wait
    while True:
        revocation = client.get(f"/v1/revocations/{revocation_id}")
        rows, all_ok = ack_rows(revocation)
        if all_ok or time.time() >= deadline:
            break
        time.sleep(0.5)
    if settings.json_output:
        print_json(revocation)
    else:
        typer.echo(f"revocation {revocation_id}  seq {revocation.get('seq')}  committed {when(revocation.get('committed_at'))}")
        print_table(["BOUNDARY", "STATE", "ACKED AT", "LATENCY"], rows, "no boundaries registered")
        verdict = "yes" if all_ok else "NO"
        typer.echo(f"all boundaries acked within {REVOCATION_TARGET_SECONDS:.0f} s: {verdict}")
    if not all_ok:
        raise typer.Exit(1)


def approve_op(
    ctx: typer.Context,
    op_hash: str = typer.Argument(..., help="op_hash from an approval_required denial."),
    ttl: int = typer.Option(600, "--ttl", help="Seconds the approval stays valid."),
) -> None:
    """Approve one exact high-risk operation (bound to its op_hash)."""
    settings: CliSettings = get_settings(ctx)
    result = settings.client("approver").post("/v1/approvals", {"tenant": settings.tenant, "op_hash": op_hash, "ttl_seconds": ttl})
    if settings.json_output:
        print_json(result)
    else:
        typer.echo(f"approved {op_hash} for {ttl} s; retry the same call (same arguments) to proceed")
