"""Grant algebra: delegation only narrows."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from warpy.core.scope import (
    Scope,
    ScopeError,
    call_problems,
    matches,
    narrow,
    narrowing_problems,
    pattern_covered,
    subset_problems,
)

PARENT = Scope(
    tools=["claims/get_claim", "claims/read_documents"],
    resources=["case:C-184", "case:C-185"],
    recipients=["agent", "adjuster-inbox"],
    can_delegate=True,
    max_depth=2,
    max_children=3,
)


def test_matches_and_coverage():
    assert matches("case:*", "case:C-1")
    assert matches("*", "anything")
    assert not matches("case:C-1", "case:C-10")
    assert pattern_covered("case:C-1", "case:*")
    assert pattern_covered("case:*", "*")
    assert not pattern_covered("case:*", "case:C-1")
    assert not pattern_covered("*", "case:*")


def test_default_child_inherits_one_level_down():
    child = narrow(PARENT)
    assert child.tools == PARENT.tools
    assert child.max_depth == 1
    assert child.can_delegate is True
    grandchild = narrow(child)
    assert grandchild.max_depth == 0
    assert grandchild.can_delegate is False
    with pytest.raises(ScopeError):
        narrow(grandchild)


def test_narrower_child_is_accepted():
    child = narrow(PARENT, Scope(tools=["claims/read_documents"], resources=["case:C-184"], recipients=["agent"]))
    assert child.resources == ["case:C-184"]


@pytest.mark.parametrize(
    "requested",
    [
        Scope(tools=["claims/approve_payment"]),
        Scope(resources=["case:C-200"]),
        Scope(resources=["case:*"]),
        Scope(recipients=["external-email"]),
        Scope(max_depth=2),
        Scope(max_children=4),
    ],
)
def test_broader_child_is_rejected(requested):
    with pytest.raises(ScopeError):
        narrow(PARENT, requested)


def test_parent_without_delegation_cannot_delegate():
    no_delegate = PARENT.model_copy(update={"can_delegate": False})
    assert "parent grant is not allowed to delegate" in narrowing_problems(no_delegate, Scope())


def test_subset_problems_for_root_requests():
    assert subset_problems(PARENT, Scope(tools=["claims/get_claim"])) == []
    assert subset_problems(PARENT, Scope(tools=["claims/*"])) != []


def test_call_problems():
    assert call_problems(PARENT, "claims/get_claim", "case:C-184", "agent") == []
    assert call_problems(PARENT, "claims/get_claim", "case:C-200", "agent") == ["resource 'case:C-200' not in grant scope"]
    assert call_problems(PARENT, "claims/export_case", None, None) == ["tool 'claims/export_case' not in grant scope"]
    assert call_problems(PARENT, "claims/get_claim", "case:C-184", "evil.example") != []


# Property: whatever a valid child scope allows, its parent allows too.
names = st.sampled_from(["a", "b", "c"])
patterns = st.one_of(st.builds(lambda n: f"t:{n}", names), st.just("t:*"), st.just("*"))
scopes = st.builds(
    Scope,
    tools=st.lists(patterns, max_size=3),
    resources=st.lists(patterns, max_size=3),
    recipients=st.lists(patterns, max_size=3),
    can_delegate=st.booleans(),
    max_depth=st.integers(0, 3),
    max_children=st.integers(0, 3),
)


@given(parent=scopes, child=scopes, value=st.builds(lambda n: f"t:{n}", names))
def test_valid_child_never_allows_more_than_parent(parent, child, value):
    if narrowing_problems(parent, child):
        return
    if not call_problems(child, value, value, value):
        assert not call_problems(parent, value, value, value)
    assert child.max_depth < parent.max_depth
    assert child.max_children <= parent.max_children
