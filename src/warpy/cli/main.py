"""The `warpy` command line: root app, global options, and the full command map.

Why one explicit map: this file doubles as the CLI's table of contents. Every
command is a plain function in a *_commands module; here we only attach them to
the right group. Modules that need other areas (control, stack, ranger) import
them inside the command function, so `warpy --help` works even when those parts
are missing or broken.
"""

import typer

from warpy.cli import evidence_commands as evidence
from warpy.cli import grant_commands as grants
from warpy.cli import migration_commands as migration
from warpy.cli import policy_commands as policy
from warpy.cli import registry_commands as registry
from warpy.cli import stack_commands as stack
from warpy.cli.client import DEFAULT_CONTROL_URL, DEFAULT_TENANT, CliSettings

app = typer.Typer(
    name="warpy",
    help="Warpy: per-task grants for AI agents, enforced at the tool gateway and the data boundary.",
    no_args_is_help=True,
    # Never dump local variables on a crash: they can hold operator tokens.
    pretty_exceptions_show_locals=False,
)


@app.callback()
def root(
    ctx: typer.Context,
    control_url: str = typer.Option(DEFAULT_CONTROL_URL, "--control-url", envvar="WARPY_CONTROL_URL", help="warpy-control base URL."),
    token: str = typer.Option(
        None,
        "--token",
        envvar="WARPY_TOKEN",
        help="Operator token. Default: the local dev token for the role each command needs (dev-viewer for reads).",
    ),
    tenant: str = typer.Option(DEFAULT_TENANT, "--tenant", envvar="WARPY_TENANT", help="Tenant to act on."),
    json_output: bool = typer.Option(False, "--json", help="Print raw JSON responses instead of tables."),
) -> None:
    """Store the global options where every command can read them."""
    ctx.obj = CliSettings(control_url=control_url, token=token, tenant=tenant, json_output=json_output)


def group(name: str, help_text: str) -> typer.Typer:
    """Create and attach a command group (e.g. `warpy grant ...`)."""
    sub = typer.Typer(help=help_text, no_args_is_help=True)
    app.add_typer(sub, name=name)
    return sub


# Wrapper commands forward unknown arguments (e.g. `-k revoke`) to pytest / bench.
PASS_THROUGH = {"allow_extra_args": True, "ignore_unknown_options": True}

# ----- local stack -----
app.command("up")(stack.up)
app.command("demo")(stack.demo)
test_group = group("test", "Run test suites.")
test_group.command("acceptance", context_settings=PASS_THROUGH)(stack.acceptance)
app.command("bench", context_settings=PASS_THROUGH)(stack.bench)

# ----- policy as code -----
app.command("plan")(policy.plan)
app.command("apply")(policy.apply)
app.command("approve")(policy.approve)
app.command("bundles")(policy.bundles)
app.command("rollback")(policy.rollback)
ranger_group = group("ranger", "Publish the active bundle to Apache Ranger and check drift.")
ranger_group.command("sync")(policy.ranger_sync)
ranger_group.command("drift")(policy.ranger_drift)


# ----- grants and incident response -----
grant_group = group("grant", "Inspect grants.")
grant_group.command("ls")(grants.grant_ls)
grant_group.command("tree")(grants.grant_tree)

preview_group = group("preview", "Blast radius of a revoke or suspend, without changing anything.")
preview_group.command("revoke")(grants.preview_revoke)
preview_group.command("suspend")(grants.preview_suspend)

app.command("revoke")(grants.revoke)
app.command("withdraw")(grants.withdraw)

suspend_group = group("suspend", "Suspend a deployment, run or mandate.")
suspend_group.command("deployment")(grants.suspend_deployment)
suspend_group.command("run")(grants.suspend_run)
suspend_group.command("mandate")(grants.suspend_mandate)

resume_group = group("resume", "Resume a suspended deployment or mandate.")
resume_group.command("deployment")(grants.resume_deployment)
resume_group.command("mandate")(grants.resume_mandate)

app.command("acks")(grants.acks)
app.command("approve-op")(grants.approve_op)

# ----- evidence -----
app.command("trace")(evidence.trace)
app.command("export")(evidence.export)
evidence_group = group("evidence", "Verify and checkpoint the evidence store.")
evidence_group.command("verify")(evidence.verify)
evidence_group.command("checkpoint")(evidence.checkpoint)

# ----- registry and coverage -----
app.command("deployments")(registry.deployments)
app.command("boundaries")(registry.boundaries)
app.command("sightings")(registry.sightings)
routes_group = group("routes", "Route inventory and coverage (enforced / observable / unknown).")
routes_group.command("map")(registry.routes_map)
routes_group.command("add")(registry.routes_add)

# ----- migration -----
observe_group = group("observe", "Observe mode: what enforcement would do.")
observe_group.command("report")(migration.observe_report)
cutover_group = group("cutover", "Retire the shared credential.")
cutover_group.command("verify")(migration.cutover_verify)


if __name__ == "__main__":
    app()
