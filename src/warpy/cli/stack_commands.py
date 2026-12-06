"""Local stack commands: `warpy up`, `warpy demo`, and thin wrappers for acceptance tests and benchmarks.

`warpy up` is the 2-minute evaluation path (WARPY_PLAN §7): one process runs
control, the gateway, the claims tool server, data service and business system
with the Maya/Dev/scheduler scenario seeded. The stack itself is
`warpy.stack.start_stack` (reference area); this module only starts it, prints
where things are, and stops it cleanly on Ctrl+C.
"""

import importlib.util
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import typer

from warpy.cli.output import fail, print_table

PORTS_HELP = (
    "'default' (the CONTRACTS §1 ports 8700-8704), 'free' (any free ports), "
    "or overrides of the defaults like 'control=9700,gateway=9701' (names: control, gateway, mcp, data, business)."
)

# The CONTRACTS §1 ports, same as warpy.stack.DEFAULT_PORTS (kept here so --help needs no stack import).
STANDARD_PORTS = {"control": 8700, "gateway": 8701, "mcp": 8702, "data": 8703, "business": 8704}


def parse_ports(text: str) -> dict[str, int] | None:
    """'free' -> None (the stack picks free ports); 'default' -> the standard ports;
    'name=port,...' -> the standard ports with those overridden."""
    text = text.strip()
    if text == "free":
        return None
    ports = dict(STANDARD_PORTS)
    if text in ("", "default"):
        return ports
    for item in text.split(","):
        name, sep, port = item.partition("=")
        name = name.strip()
        if not sep or not port.strip().isdigit() or name not in STANDARD_PORTS:
            fail(f"bad --ports entry {item!r}; expected name=port with name in {', '.join(STANDARD_PORTS)}")
        ports[name] = int(port)
    return ports


def print_stack(stack: Any) -> None:
    """Print the stack's component URLs and local dev operator tokens."""
    typer.echo("warpy reference stack is up\n")
    print_table(["COMPONENT", "URL"], [[name, url] for name, url in sorted(dict(stack.urls).items())])
    typer.echo("")
    # These are the fixed local dev tokens from CONTRACTS §2, not secrets.
    print_table(["ROLE", "DEV TOKEN"], [[role, token] for role, token in sorted(dict(stack.tokens).items())])
    shared_key = getattr(stack, "shared_api_key", None)
    if shared_key:
        # The legacy shared credential that cutover retires; needed by `warpy cutover verify --key`.
        typer.echo(f"\nlegacy shared claims API key (retire at cutover): {shared_key}")


def start(base_dir: Path, ports: dict[str, int] | None) -> Any:
    """Start the reference stack, with a clear message if that area is not available yet."""
    try:
        from warpy.stack import start_stack
    except ImportError as exc:
        fail(f"the reference stack (warpy.stack) is not available: {exc}")
    base_dir.mkdir(parents=True, exist_ok=True)
    return start_stack(base_dir, ports=ports)


def up(
    base_dir: Path = typer.Option(Path(".warpy"), "--dir", help="Where local state (SQLite files) lives."),
    ports: str = typer.Option("default", "--ports", help=PORTS_HELP),
) -> None:
    """Start the local reference stack (seeded claims scenario) and keep it running until Ctrl+C."""
    stack = start(base_dir, parse_ports(ports))
    try:
        print_stack(stack)
        typer.echo("\ntry: warpy deployments | warpy demo | warpy routes map      (Ctrl+C to stop)")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        typer.echo("\nstopping...")
    finally:
        stack.stop()


def demo(ports: str = typer.Option("free", "--ports", help=PORTS_HELP)) -> None:
    """Start a throwaway stack in a temp dir and run the Maya/Dev/scheduler story end to end."""
    with tempfile.TemporaryDirectory(prefix="warpy-demo-") as tmp:
        stack = start(Path(tmp), parse_ports(ports))
        try:
            from warpy.reference.claims.demo import run_demo

            result = run_demo(stack)
        finally:
            stack.stop()
    if result is False:  # the demo reports failure explicitly; anything else counts as done
        raise typer.Exit(1)


def acceptance(ctx: typer.Context) -> None:
    """Run the PRD acceptance suite: pytest acceptance -m acceptance (extra args are passed through)."""
    if not Path("acceptance").is_dir():
        fail("no ./acceptance directory here; run from the repository root")
    command = [sys.executable, "-m", "pytest", "acceptance", "-m", "acceptance", *ctx.args]
    raise typer.Exit(subprocess.run(command).returncode)


def bench(ctx: typer.Context) -> None:
    """Run the benchmarks: python -m bench (extra args are passed through)."""
    if importlib.util.find_spec("bench") is None and not Path("bench").is_dir():
        fail("no bench package found; run from the repository root (benchmarks arrive in a later wave)")
    raise typer.Exit(subprocess.run([sys.executable, "-m", "bench", *ctx.args]).returncode)
