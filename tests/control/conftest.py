"""Fixtures for warpy-control tests: a freshly seeded control plane per test."""

import pytest

from tests.control.helpers import Harness


@pytest.fixture
def control(tmp_path) -> Harness:
    harness = Harness(tmp_path).seed()
    yield harness
    harness.app.state.store.close()


@pytest.fixture
def bare_control(tmp_path) -> Harness:
    """Control with nothing seeded."""
    harness = Harness(tmp_path)
    yield harness
    harness.app.state.store.close()
