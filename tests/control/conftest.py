"""Fixtures for warpy-control tests: a freshly seeded control plane per test."""

import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.control.helpers import Harness
from warpy.control import grants


@pytest.fixture
def control(tmp_path: Path) -> Harness:
    harness = Harness(tmp_path).seed()
    yield harness
    harness.app.state.store.close()


@pytest.fixture
def bare_control(tmp_path: Path) -> Harness:
    """Control with nothing seeded."""
    harness = Harness(tmp_path)
    yield harness
    harness.app.state.store.close()


@dataclass
class ControlClock:
    now: float

    def time(self) -> float:
        return self.now


@pytest.fixture
def control_clock(monkeypatch: pytest.MonkeyPatch) -> ControlClock:
    # Align with the real JWT verifier initially. Advancing this clock changes
    # control's domain checks while leaving signature verification untouched.
    clock = ControlClock(time.time())
    monkeypatch.setattr(grants, "time", clock)
    return clock
