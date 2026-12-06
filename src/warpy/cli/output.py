"""Plain-text output helpers: aligned tables, timestamps, verdict marks, raw JSON.

Why plain text: operators paste CLI output into incident tickets and chat, and
scripts parse it. Fixed-width columns survive both; boxes and colours do not.
``--json`` prints the server's raw response instead, for scripts that want it.
"""

import json
import time
from datetime import datetime
from typing import Any, NoReturn

import typer

OK_MARK = "✔"
FAIL_MARK = "✘"


def fail(message: str, code: int = 1) -> NoReturn:
    """Print ``error: message`` to stderr and exit non-zero (no traceback)."""
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def mark(ok: bool) -> str:
    """✔ for good / allowed, ✘ for bad / denied."""
    return OK_MARK if ok else FAIL_MARK


def print_json(data: Any) -> None:
    """Print data as indented JSON (the --json output of every command)."""
    typer.echo(json.dumps(data, indent=2, sort_keys=True, default=str))


def format_table(headers: list[str], rows: list[list[Any]]) -> str:
    """Return rows as left-aligned columns separated by two spaces."""
    text_rows = [[cell_text(cell) for cell in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in text_rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip()]
    for row in text_rows:
        lines.append("  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip())
    return "\n".join(lines)


def print_table(headers: list[str], rows: list[list[Any]], empty: str = "(none)") -> None:
    """Print a table, or ``empty`` when there are no rows."""
    typer.echo(format_table(headers, rows) if rows else empty)


def cell_text(value: Any) -> str:
    """Render one table cell: '-' for missing, yes/no for booleans, compact JSON for objects."""
    if value is None or value == "":
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return str(value)


def when(timestamp: float | None) -> str:
    """Unix time -> local 'YYYY-MM-DD HH:MM:SS' ('-' when unknown)."""
    if timestamp is None:
        return "-"
    return datetime.fromtimestamp(float(timestamp)).strftime("%Y-%m-%d %H:%M:%S")


def ago(timestamp: float | None, now: float | None = None) -> str:
    """Unix time -> '5s ago' / 'in 2m' (relative to now)."""
    if timestamp is None:
        return "-"
    now = time.time() if now is None else now
    delta = float(timestamp) - now
    return f"in {duration(delta)}" if delta > 0 else f"{duration(-delta)} ago"


def duration(seconds: float) -> str:
    """Seconds -> compact '42s' / '5m' / '3h' / '2d'."""
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60}m"
    if seconds < 172800:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def join(values: list[Any] | None) -> str:
    """List -> 'a, b, c' ('-' when empty)."""
    return ", ".join(str(v) for v in values) if values else "-"
