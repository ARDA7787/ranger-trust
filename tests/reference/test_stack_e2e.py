"""Run the reference claims scenario with live Ranger services in GitHub Actions."""

import sqlite3
from collections.abc import Iterator

import pytest

from warpy.reference.claims.demo import demo_failures, run_demo
from warpy.stack import Stack, start_stack

pytestmark = [pytest.mark.acceptance, pytest.mark.docker]


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    running = start_stack(tmp_path_factory.mktemp("warpy"))
    try:
        yield running
    finally:
        running.stop()


def test_reference_claims_scenario(stack: Stack) -> None:
    steps = run_demo(stack)

    failures = demo_failures(steps)
    assert not failures, "\n".join(failures)
    with sqlite3.connect(stack.base_dir / "claims.db") as connection:
        messages = connection.execute("SELECT case_id, recipient FROM sent_messages").fetchall()
    assert messages == [("C-184", "case-workspace:C-184")]
    assert stack.http.get(f"{stack.urls['data']}/healthz").json()["legacy_enabled"] is False
