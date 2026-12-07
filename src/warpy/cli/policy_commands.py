"""Compile and review governance, then publish approved policy through Ranger."""

from pathlib import Path

import httpx
import typer

from warpy.cli.client import DEV_TOKENS, CliSettings, error_detail, get_settings
from warpy.cli.output import FAIL_MARK, OK_MARK, fail, print_json, print_table, when
from warpy.core.bundle import PolicyBundle

DEFAULT_GOVERNANCE_FILE = "governance.yaml"
DEFAULT_RANGER_URL = "http://127.0.0.1:6080"
DEFAULT_RANGER_USER = "admin"
DEFAULT_RANGER_PASSWORD = "rangerR0cks!"  # the well-known local docker default (deploy/compose)


def reference_governance_path() -> Path:
    """The claims reference scenario's governance.yaml shipped inside the package."""
    import warpy.reference.claims

    return Path(warpy.reference.claims.__file__).parent / "governance.yaml"


def resolve_governance_file(file: Path | None) -> Path:
    """The file to compile: as given, else ./governance.yaml, else the reference scenario's."""
    if file is not None:
        if not file.exists():
            fail(f"governance file {file} does not exist")
        return file
    local = Path(DEFAULT_GOVERNANCE_FILE)
    if local.exists():
        return local
    reference = reference_governance_path()
    typer.echo(f"note: no ./{DEFAULT_GOVERNANCE_FILE}; using the reference scenario's {reference}", err=True)
    return reference


def compile_file(path: Path, version: str | None) -> PolicyBundle:
    """Compile governance.yaml into a PolicyBundle, turning compiler errors into a clean exit."""
    import yaml

    from warpy.ranger.compiler import compile_bundle, load_governance

    try:
        return compile_bundle(load_governance(path), version=version)
    except (OSError, ValueError, KeyError, yaml.YAMLError) as exc:
        fail(f"cannot compile {path}: {exc}")


def active_bundle(settings: CliSettings, tenant: str) -> PolicyBundle | None:
    """The tenant's active PolicyBundle from control, or None if nothing is active yet."""
    raw = settings.client().get_or_none(f"/v1/policy-bundles/{tenant}/active")
    return PolicyBundle.model_validate(raw) if raw else None


def plan(
    ctx: typer.Context,
    file: Path = typer.Argument(None, help="governance.yaml to compile (default ./governance.yaml)."),
    version: str = typer.Option(None, help="Version label (default: chosen by the compiler)."),
) -> None:
    """Compile governance.yaml and show how it differs from the active bundle. Changes nothing."""
    from warpy.ranger.compiler import diff_bundles

    settings = get_settings(ctx)
    path = resolve_governance_file(file)
    new = compile_file(path, version)
    old = active_bundle(settings, new.tenant)
    changes = diff_bundles(old, new)
    if settings.json_output:
        print_json({"tenant": new.tenant, "from": old.version if old else None, "to": new.version, "changes": changes})
        return
    typer.echo(f"plan for tenant {new.tenant}: {old.version if old else '(no active bundle)'} -> {new.version}  ({path})")
    if not changes:
        typer.echo("no changes")
        return
    for change in changes:
        typer.echo(f"  {change}")
    typer.echo(f"\n{len(changes)} change(s). Propose with: warpy apply {path}")


def apply(
    ctx: typer.Context,
    file: Path = typer.Argument(None, help="governance.yaml to compile (default ./governance.yaml)."),
    version: str = typer.Option(None, help="Version label (default: chosen by the compiler)."),
) -> None:
    """Propose a compiled bundle for a separate approver to publish."""
    settings = get_settings(ctx)
    bundle = compile_file(resolve_governance_file(file), version)
    result = settings.client("author").post("/v1/policy-bundles", {"bundle": bundle.model_dump(mode="json")})
    if settings.json_output:
        print_json(result)
        return
    typer.echo(f"proposed {bundle.tenant} bundle {result.get('version')} (status {result.get('status')}, author {result.get('author')})")
    typer.echo(f"next: a different person approves it with `warpy --tenant {bundle.tenant} approve {result.get('version')}`")


def approve(ctx: typer.Context, version: str = typer.Argument(..., help="Proposed bundle version.")) -> None:
    """Approve a proposed bundle and activate it after Ranger confirms the revision."""
    settings = get_settings(ctx)
    result = _release(settings, version, "approve")
    if settings.json_output:
        print_json(result)
    else:
        typer.echo(f"{OK_MARK} bundle {version} approved and active for tenant {settings.tenant}")
        typer.echo("check rollout with: warpy boundaries   (POLICY VERSIONS column)")


def bundles(ctx: typer.Context) -> None:
    """Bundle history: version, status, author, approver, times."""
    settings = get_settings(ctx)
    history = settings.client().get(f"/v1/policy-bundles/{settings.tenant}")
    if settings.json_output:
        print_json(history)
        return
    rows = [
        [b.get("version"), b.get("status"), b.get("author"), b.get("approver"), when(b.get("proposed_at")), when(b.get("activated_at"))]
        for b in history
    ]
    print_table(["VERSION", "STATUS", "AUTHOR", "APPROVER", "PROPOSED", "ACTIVATED"], rows, "no bundles")


def rollback(ctx: typer.Context, version: str = typer.Argument(..., help="Older bundle version to re-activate.")) -> None:
    """Publish and verify a previously active bundle before rolling back."""
    settings = get_settings(ctx)
    result = _release(settings, version, "rollback")
    if settings.json_output:
        print_json(result)
    else:
        typer.echo(f"{OK_MARK} tenant {settings.tenant} rolled back to bundle {version} (grants untouched)")


# ----- Ranger -----

RANGER_URL_OPTION = typer.Option(DEFAULT_RANGER_URL, "--ranger-url", envvar="WARPY_RANGER_URL", help="Ranger Admin URL.")
RANGER_USER_OPTION = typer.Option(DEFAULT_RANGER_USER, "--ranger-user", envvar="WARPY_RANGER_USER", help="Ranger Admin user.")
RANGER_PASSWORD_OPTION = typer.Option(
    DEFAULT_RANGER_PASSWORD, "--ranger-password", envvar="WARPY_RANGER_PASSWORD", help="Ranger Admin password.", show_default=False
)


def _release(settings: CliSettings, version: str, mode: str) -> dict:
    """Load the approved candidate from control and use the shared publication path."""
    from warpy.ranger.admin import RangerAdminError
    from warpy.stack import publish_bundle

    path = f"/v1/policy-bundles/{settings.tenant}/{version}/bundle"
    raw = settings.client("approver").get(path)
    bundle = PolicyBundle.model_validate(raw)
    if (bundle.tenant, bundle.version) != (settings.tenant, version):
        fail("control returned a different policy bundle")
    try:
        return publish_bundle(
            settings.control_url, settings.token or DEV_TOKENS["approver"], bundle, mode=mode,
        )
    except httpx.HTTPStatusError as exc:
        fail(f"policy publication failed (HTTP {exc.response.status_code}): {error_detail(exc.response)}")
    except (httpx.HTTPError, RangerAdminError, RuntimeError, ValueError, OSError) as exc:
        fail(f"policy publication failed: {exc}")


def _require_active(settings: CliSettings) -> PolicyBundle:
    bundle = active_bundle(settings, settings.tenant)
    if bundle is None:
        fail(f"tenant {settings.tenant} has no active bundle; run `warpy apply` and `warpy approve` first")
    return bundle


def ranger_sync(ctx: typer.Context) -> None:
    """Republish the active revision and verify that Ranger loaded it."""
    settings = get_settings(ctx)
    active = active_bundle(settings, settings.tenant)
    if active is not None:
        version = active.version
    else:
        rows = settings.client().get(f"/v1/policy-bundles/{settings.tenant}")
        paused = [row for row in rows if row["status"] == "paused"]
        if not paused:
            fail(f"tenant {settings.tenant} has no active or paused bundle")
        version = max(paused, key=lambda row: row.get("activated_at") or 0)["version"]
    result = _release(settings, version, "sync")
    if settings.json_output:
        print_json(result)
        return
    typer.echo(f"{OK_MARK} republished and verified bundle {version} for tenant {settings.tenant}")


def ranger_drift(
    ctx: typer.Context,
    ranger_url: str = RANGER_URL_OPTION,
    ranger_user: str = RANGER_USER_OPTION,
    ranger_password: str = RANGER_PASSWORD_OPTION,
) -> None:
    """Compare Ranger's policies with the active bundle. Exit 1 if they drifted."""
    from warpy.ranger.admin import RangerAdmin, RangerAdminError

    settings = get_settings(ctx)
    bundle = _require_active(settings)
    admin = RangerAdmin(ranger_url, ranger_user, ranger_password, trino_service="trino")
    try:
        problems = admin.drift(bundle)
    except (RangerAdminError, httpx.HTTPError) as exc:
        fail(f"Ranger drift check failed: {exc}")
    finally:
        admin.close()
    if settings.json_output:
        print_json({"version": bundle.version, "drift": problems})
    elif problems:
        typer.echo(f"{FAIL_MARK} Ranger drifted from bundle {bundle.version}:")
        for problem in problems:
            typer.echo(f"  - {problem}")
    else:
        typer.echo(f"{OK_MARK} Ranger matches bundle {bundle.version}")
    if problems:
        raise typer.Exit(1)
