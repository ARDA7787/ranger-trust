"""Registry and coverage commands: deployments, boundaries, sightings, and the route map.

These answer "what agents exist, which boundaries are current, what did we see
that we cannot attribute, and which paths to protected data are actually
enforced?" (PRD: honest coverage). Every route is shown as enforced,
observable or unknown; nothing is rounded up.
"""

import time
from collections import Counter

import typer

from warpy.cli.client import get_settings
from warpy.cli.output import ago, cell_text, print_json, print_table

COVERAGE_ORDER = {"unknown": 0, "observable": 1, "enforced": 2}  # worst first


def deployments(ctx: typer.Context) -> None:
    """List deployments with status, active runs, last seen and the idle flag."""
    settings = get_settings(ctx)
    rows_in = settings.client().get("/v1/deployments", {"tenant": settings.tenant})
    if settings.json_output:
        print_json(rows_in)
        return
    now = time.time()
    rows = [
        [d.get("deployment_id"), d.get("agent_id"), d.get("version_id"), d.get("status"), d.get("active_runs"),
         ago(d.get("last_seen"), now) if d.get("last_seen") else "never", "IDLE" if d.get("idle") else "-"]
        for d in rows_in
    ]
    print_table(["DEPLOYMENT", "AGENT", "VERSION", "STATUS", "ACTIVE RUNS", "LAST SEEN", "IDLE"], rows, "no deployments")


def boundaries(ctx: typer.Context) -> None:
    """List enforcement boundaries: last acked change, lease freshness and activated policy versions."""
    settings = get_settings(ctx)
    rows_in = settings.client().get("/v1/boundaries")
    if settings.json_output:
        print_json(rows_in)
        return
    now = time.time()
    rows = []
    for b in rows_in:
        lease_until = b.get("lease_until")
        if lease_until is None:
            lease = "none"
        elif lease_until > now:
            lease = f"fresh ({ago(lease_until, now)})"
        else:
            lease = f"EXPIRED ({ago(lease_until, now)})"
        versions = ", ".join(f"{t}={v}" for t, v in sorted((b.get("policy_versions") or {}).items())) or "-"
        rows.append([b.get("id"), b.get("kind"), b.get("last_ack_seq"), ago(b.get("last_ack_at"), now), lease, versions])
    print_table(["BOUNDARY", "KIND", "ACK SEQ", "LAST ACK", "LEASE", "POLICY VERSIONS"], rows, "no boundaries registered")


def sightings(ctx: typer.Context) -> None:
    """List activity boundaries saw but could not attribute (no or invalid token)."""
    settings = get_settings(ctx)
    rows_in = settings.client().get("/v1/sightings", {"tenant": settings.tenant})
    if settings.json_output:
        print_json(rows_in)
        return
    now = time.time()
    rows = [[ago(s.get("at"), now), s.get("boundary_id"), s.get("source"), s.get("kind"), cell_text(s.get("detail"))] for s in rows_in]
    print_table(["SEEN", "BOUNDARY", "SOURCE", "KIND", "DETAIL"], rows, "no sightings")


def routes_map(ctx: typer.Context) -> None:
    """Show every known route to protected systems and its coverage (worst first)."""
    settings = get_settings(ctx)
    routes = settings.client().get("/v1/routes", {"tenant": settings.tenant})
    if settings.json_output:
        print_json(routes)
        return
    routes = sorted(routes, key=lambda r: (COVERAGE_ORDER.get(r.get("coverage"), -1), r.get("id", "")))
    rows = [[r.get("id"), r.get("kind"), r.get("coverage", "?").upper(), r.get("credential"), r.get("target"), r.get("evidence")] for r in routes]
    print_table(["ROUTE", "KIND", "COVERAGE", "CREDENTIAL", "TARGET", "EVIDENCE"], rows, "no routes registered")
    counts = Counter(r.get("coverage") for r in routes)
    typer.echo(
        f"\n{len(routes)} route(s): {counts['enforced']} enforced, {counts['observable']} observable, {counts['unknown']} unknown"
    )


def routes_add(
    ctx: typer.Context,
    route_id: str = typer.Option(..., "--id", help="Route ID, e.g. direct:claims-shared-key."),
    kind: str = typer.Option(..., help="gateway | direct | queue | job"),
    target: str = typer.Option(..., help="Where the route goes (URL, queue name, job name)."),
    credential: str = typer.Option(..., help="Credential the route uses, e.g. warpy-grant or claims-shared-key."),
    coverage: str = typer.Option("unknown", help="enforced | observable | unknown"),
    evidence: str = typer.Option("", help="Why you believe that coverage level."),
) -> None:
    """Register (or update) a route in the inventory."""
    settings = get_settings(ctx)
    body = {"id": route_id, "tenant": settings.tenant, "kind": kind, "target": target, "credential": credential,
            "coverage": coverage, "evidence": evidence}
    result = settings.client("responder").post("/v1/routes", body)
    if settings.json_output:
        print_json(result)
    else:
        typer.echo(f"route {route_id} saved ({kind}, {coverage})")
