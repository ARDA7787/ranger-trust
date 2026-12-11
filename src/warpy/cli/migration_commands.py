"""Migration commands: `observe report` (PRD stage 2) and `cutover verify` (credential retirement).

observe report: while the gateway runs in observe mode it records verdicts with
``enforced=false`` and lets calls through. This report shows what WOULD have
been denied (so policy can be fixed before enforcing) and the tools each
deployment and purpose really used (a least-privilege starting point).

cutover verify: the release criterion says the old shared credential must be
rejected on every enumerated route. We probe each route that uses it and
require 401/403. Anything else (accepted, unreachable, not probeable) fails,
because we cannot prove the route is closed (fail closed).
"""

import time
from collections import Counter, defaultdict
from typing import Any

import httpx
import typer

from warpy.cli import client as client_module
from warpy.cli.client import get_settings
from warpy.cli.output import FAIL_MARK, OK_MARK, fail, join, print_json, print_table

REJECTED_STATUSES = {401, 403}


# ----- observe report -----


def observe_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarise observe-mode records: would-be denials and the tools actually used.

    Only records with ``enforced == False`` count; enforced decisions already
    took effect and are not "would-be" anything.
    """
    observed = [r for r in records if r.get("enforced") is False]
    denials = [r for r in observed if r.get("verdict") == "deny"]
    behavior_limits = Counter(
        annotation["rule"]
        for record in denials
        if (annotation := record.get("behavior") or {}).get("simulated_deny") is True and annotation.get("rule")
    )
    allowed_tool_calls = [r for r in observed if r.get("verdict") == "allow" and r.get("boundary") == "gateway"]
    tools_by_deployment: dict[str, set[str]] = defaultdict(set)
    tools_by_purpose: dict[str, set[str]] = defaultdict(set)
    for record in allowed_tool_calls:
        tools_by_deployment[record.get("deployment_id") or "?"].add(record["action"])
        purpose = f"{record.get('purpose')}@{record.get('purpose_version')}" if record.get("purpose") else "?"
        tools_by_purpose[purpose].add(record["action"])
    return {
        "observed": len(observed),
        "would_deny": len(denials),
        "denials_by_reason": Counter(r.get("reason") for r in denials).most_common(),
        "behavior_denials_by_rule": sorted(behavior_limits.items(), key=lambda item: (-item[1], item[0])),
        "denials_by_tool": Counter(r.get("action") for r in denials).most_common(),
        "denials_by_subject": Counter(r.get("subject") or "-" for r in denials).most_common(),
        "suggested_tools_by_deployment": {k: sorted(v) for k, v in sorted(tools_by_deployment.items())},
        "suggested_tools_by_purpose": {k: sorted(v) for k, v in sorted(tools_by_purpose.items())},
    }


def observe_report(
    ctx: typer.Context,
    since_hours: float = typer.Option(None, "--since-hours", help="Only records from the last N hours."),
    limit: int = typer.Option(10000, help="Maximum records to read."),
) -> None:
    """Would-be denials from observe mode, plus least-privilege tool lists from observed allowed traffic."""
    settings = get_settings(ctx)
    since = time.time() - since_hours * 3600 if since_hours is not None else None
    records = settings.client().get("/v1/evidence/records", {"tenant": settings.tenant, "since": since, "limit": limit})
    summary = observe_summary(records)
    if settings.json_output:
        print_json(summary)
        return
    if summary["observed"] == 0:
        typer.echo("no observe-mode records (enforced=false) found; is the gateway running with mode=observe?")
        return
    typer.echo(f"{summary['observed']} observed decisions, {summary['would_deny']} would have been DENIED if enforced\n")
    for title, key in (("By reason", "denials_by_reason"), ("By tool", "denials_by_tool"), ("By subject", "denials_by_subject")):
        typer.echo(f"Would-be denials {title.lower()}:")
        print_table([title.split()[1].upper(), "COUNT"], [list(item) for item in summary[key]], "  (none)")
        typer.echo("")
    if summary["behavior_denials_by_rule"]:
        typer.echo("Simulated behavior denials by limit (observe mode):")
        print_table(["LIMIT", "COUNT"], [list(item) for item in summary["behavior_denials_by_rule"]])
        typer.echo("")
    typer.echo("Suggested least-privilege tools (from observed allowed calls):")
    for deployment, tools in summary["suggested_tools_by_deployment"].items():
        typer.echo(f"  deployment {deployment}: {join(tools)}")
    for purpose, tools in summary["suggested_tools_by_purpose"].items():
        typer.echo(f"  purpose {purpose}: {join(tools)}")


# ----- cutover verify -----


def probe_route(http: httpx.Client, target: str, header: str, key: str) -> tuple[bool, str]:
    """Call one route with the retired credential. Pass only on an explicit 401/403."""
    if not target.startswith(("http://", "https://")):
        return False, "UNVERIFIED: not an HTTP route, probe it manually"
    try:
        response = http.get(target, headers={header: key})
    except httpx.HTTPError as exc:
        return False, f"UNVERIFIED: unreachable ({exc.__class__.__name__})"
    if response.status_code in REJECTED_STATUSES:
        return True, f"rejected (HTTP {response.status_code})"
    if response.status_code < 400:
        return False, f"STILL ACCEPTS the shared credential (HTTP {response.status_code})"
    # e.g. 404 or 500: not proof that the credential is refused, so it does not pass.
    return False, f"UNVERIFIED: HTTP {response.status_code}, expected 401/403"


def cutover_verify(
    ctx: typer.Context,
    credential: str = typer.Option("claims-shared-key", help="Route credential label to retire (as registered in the route map)."),
    key: str = typer.Option(None, "--key", envvar="WARPY_LEGACY_KEY", help="The retired shared key value to probe with."),
    header: str = typer.Option("X-Claims-Api-Key", help="Header that carries the shared key."),
    extra_targets: list[str] = typer.Option([], "--target", help="Extra URL to probe (repeatable), beyond the route map."),
) -> None:
    """Probe every route that used the retired shared credential; exit 1 unless all reject it."""
    settings = get_settings(ctx)
    if not key:
        fail("pass the retired shared key with --key or WARPY_LEGACY_KEY (probing with a wrong key proves nothing)")
    routes = settings.client().get("/v1/routes", {"tenant": settings.tenant})
    probes = [(r["id"], r["target"]) for r in routes if r.get("credential") == credential]
    probes += [(f"extra:{target}", target) for target in extra_targets]
    if not probes:
        fail(f"no enumerated route uses credential {credential!r}; nothing was verified")
    results = []
    with client_module.new_http_client("") as http:
        for route_id, target in probes:
            passed, detail = probe_route(http, target, header, key)
            results.append({"route": route_id, "target": target, "passed": passed, "detail": detail})
    all_passed = all(r["passed"] for r in results)
    if settings.json_output:
        print_json({"credential": credential, "passed": all_passed, "routes": results})
    else:
        rows = [[OK_MARK if r["passed"] else FAIL_MARK, r["route"], r["target"], r["detail"]] for r in results]
        print_table(["", "ROUTE", "TARGET", "RESULT"], rows)
        passed_count = sum(r["passed"] for r in results)
        verdict = "PASS" if all_passed else "FAIL"
        typer.echo(f"\ncutover {verdict}: {passed_count}/{len(results)} route(s) reject credential {credential!r}")
    if not all_passed:
        raise typer.Exit(1)
