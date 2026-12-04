"""Grant scope and the delegation rules ("delegation only narrows").

A scope says what a grant lets its holder do:

    tools       which tools, as "server/tool" ("claims/get_claim") or "server/*"
    resources   which resources, as "type:id" ("case:C-184") or "type:*"
    recipients  where results may go ("agent", "adjuster-inbox", ...)
    can_delegate, max_depth, max_children
                whether and how far this grant may be delegated further

Patterns may end in a single "*" (meaning "anything with this prefix"), or be
just "*" (anything). Nothing else is special.
"""

from pydantic import BaseModel, ConfigDict


class ScopeError(ValueError):
    """Raised when a requested child scope is broader than its parent allows."""


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tools: list[str] = []
    resources: list[str] = []
    recipients: list[str] = []
    can_delegate: bool = False
    # How many more delegation levels are allowed *below* this grant.
    max_depth: int = 0
    # How many active direct children this grant may have at once.
    max_children: int = 0


def matches(pattern: str, value: str) -> bool:
    """True if a concrete ``value`` matches ``pattern`` ("*", "case:*", or exact)."""
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return pattern == value


def pattern_covered(child: str, parent: str) -> bool:
    """True if everything ``child`` can match is also matched by ``parent``.

    Works for concrete values and wildcards alike:
    "case:C-1" is covered by "case:*"; "case:*" is covered by "*" but not by "case:C-1".
    """
    if parent == "*":
        return True
    if parent.endswith("*"):
        return child.startswith(parent[:-1])
    return child == parent


def _all_covered(children: list[str], parents: list[str]) -> list[str]:
    """Return the child patterns that no parent pattern covers."""
    return [c for c in children if not any(pattern_covered(c, p) for p in parents)]


def subset_problems(outer: Scope, inner: Scope) -> list[str]:
    """List every way ``inner`` is broader than ``outer`` (empty list = inner fits inside).

    Used when a caller asks for less than it is entitled to (e.g. a root grant
    narrower than its purpose allows).
    """
    problems = []
    for tool in _all_covered(inner.tools, outer.tools):
        problems.append(f"tool {tool!r} is outside the allowed scope")
    for resource in _all_covered(inner.resources, outer.resources):
        problems.append(f"resource {resource!r} is outside the allowed scope")
    for recipient in _all_covered(inner.recipients, outer.recipients):
        problems.append(f"recipient {recipient!r} is outside the allowed scope")
    if inner.can_delegate and not outer.can_delegate:
        problems.append("delegation is not allowed")
    if inner.max_depth > outer.max_depth:
        problems.append("max_depth exceeds the allowed depth")
    if inner.max_children > outer.max_children:
        problems.append("max_children exceeds the allowed number")
    if inner.can_delegate and inner.max_depth < 1:
        problems.append("cannot delegate with max_depth 0")
    return problems


def narrowing_problems(parent: Scope, child: Scope) -> list[str]:
    """List every way ``child`` would be broader than a valid child of ``parent``.

    A child must fit inside the parent and sit one delegation level lower.
    An empty list means the child is a valid narrowing.
    """
    problems = []
    if not parent.can_delegate or parent.max_depth < 1:
        problems.append("parent grant is not allowed to delegate")
    one_level_down = parent.model_copy(
        update={"max_depth": max(parent.max_depth - 1, 0), "can_delegate": parent.max_depth - 1 >= 1}
    )
    problems.extend(subset_problems(one_level_down, child))
    return problems


def narrow(parent: Scope, requested: Scope | None = None) -> Scope:
    """Return the scope for a new child grant of ``parent``.

    With no request, the child inherits the parent's remaining scope one level
    down. With a request, it must be a subset (see narrowing_problems), else
    ScopeError is raised.
    """
    if requested is None:
        depth = parent.max_depth - 1
        requested = parent.model_copy(
            update={"max_depth": max(depth, 0), "can_delegate": parent.can_delegate and depth >= 1}
        )
    problems = narrowing_problems(parent, requested)
    if problems:
        raise ScopeError("; ".join(problems))
    return requested


def call_problems(scope: Scope, tool: str, resource: str | None, recipient: str | None) -> list[str]:
    """List why a concrete tool call does not fit ``scope`` (empty list = fits).

    ``resource`` and ``recipient`` are None when the tool has no resource or
    recipient argument; those checks are then skipped.
    """
    problems = []
    if not any(matches(p, tool) for p in scope.tools):
        problems.append(f"tool {tool!r} not in grant scope")
    if resource is not None and not any(matches(p, resource) for p in scope.resources):
        problems.append(f"resource {resource!r} not in grant scope")
    if recipient is not None and not any(matches(p, recipient) for p in scope.recipients):
        problems.append(f"recipient {recipient!r} not in grant scope")
    return problems
