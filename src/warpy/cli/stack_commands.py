"""Launch the Ranger-backed reference stack and run its acceptance commands."""

import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import typer

from warpy.cli.output import fail, print_table

if TYPE_CHECKING:
    from warpy.stack import Stack

PORTS_HELP = (
    "'default' (the CONTRACTS §1 ports 8700-8704), 'free' (any free ports), "
    "or overrides of the defaults like 'control=9700,gateway=9701' (names: control, gateway, mcp, data, business)."
)


def parse_ports(text: str) -> dict[str, int] | None:
    """'free' -> None (the stack picks free ports); 'default' -> the standard ports;
    'name=port,...' -> the standard ports with those overridden."""
    from warpy.stack import DEFAULT_PORTS

    text = text.strip()
    if text == "free":
        return None
    ports = dict(DEFAULT_PORTS)
    if text in ("", "default"):
        return ports
    for item in text.split(","):
        name, sep, port = item.partition("=")
        name = name.strip()
        if not sep or not port.strip().isdecimal() or name not in DEFAULT_PORTS:
            fail(f"bad --ports entry {item!r}. Use name=port with one of {', '.join(DEFAULT_PORTS)}")
        try:
            number = int(port)
        except ValueError:
            fail(f"bad --ports entry {item!r}. Use a port between 1 and 65535")
        if not 1 <= number <= 65535:
            fail(f"bad --ports entry {item!r}. Use a port between 1 and 65535")
        ports[name] = number
    if len(set(ports.values())) != len(ports):
        fail("each reference-stack component needs a different port")
    return ports


def print_stack(stack: "Stack") -> None:
    """Print the stack's component URLs and local dev operator tokens."""
    typer.echo("warpy reference stack is up\n")
    print_table(["COMPONENT", "URL"], [[name, url] for name, url in sorted(dict(stack.urls).items())])
    typer.echo("")
    # These are the fixed local dev tokens from CONTRACTS §2, not secrets.
    print_table(["ROLE", "DEV TOKEN"], [[role, token] for role, token in sorted(dict(stack.tokens).items())])


def start(base_dir: Path, ports: dict[str, int] | None) -> "Stack":
    """Start the reference stack with the configured Ranger and Trino services."""
    from warpy.stack import start_stack

    try:
        return start_stack(base_dir, ports=ports)
    except (OSError, ValueError, RuntimeError, httpx.HTTPError) as exc:
        fail(f"cannot start the reference stack: {exc}")


def up(
    base_dir: Path = typer.Option(Path(".warpy"), "--dir", help="Directory for the reference stack state and evidence."),
    ports: str = typer.Option("default", "--ports", help=PORTS_HELP),
) -> None:
    """Start the local reference stack (seeded claims scenario) and keep it running until Ctrl+C."""
    stack = start(base_dir, parse_ports(ports))
    try:
        print_stack(stack)
        typer.echo("\nInspect with warpy deployments or warpy routes map. Press Ctrl+C to stop.")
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
            from warpy.reference.claims.demo import demo_failures, run_demo

            failures = demo_failures(run_demo(stack))
        finally:
            stack.stop()
    if failures:
        fail("demo failed:\n" + "\n".join(failures))


def acceptance(ctx: typer.Context) -> None:
    """Run the reference acceptance suite, forwarding additional arguments to pytest."""
    tests = Path("tests/reference")
    if not tests.is_dir():
        fail("run warpy test acceptance from the repository root")
    command = [sys.executable, "-m", "pytest", str(tests), "-m", "acceptance", *ctx.args]
    raise typer.Exit(subprocess.run(command, check=False).returncode)
