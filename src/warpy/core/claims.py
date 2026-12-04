"""The claims inside every warpy token.

Build a token with ``sign_jwt(model.model_dump(exclude_none=True), ...)`` and read
one back with ``Model.model_validate(verify_jwt(...))``.

Who signs what:

    TaskAssertion    a trusted business system (e.g. the claims system)
    ActorAssertion   a deployment, with its own key (private_key_jwt)
    BoundaryAssertion an enforcement boundary (gateway or data service), with its own key
    GrantClaims      warpy-control (the issuer)
    OperationClaims  the gateway, after it allowed one exact tool call
"""

from pydantic import BaseModel, ConfigDict

from warpy.core.scope import Scope

# The audience every assertion sent to warpy-control must carry.
CONTROL_AUDIENCE = "warpy"
# The audience of grant tokens: the tool gateway boundary.
GATEWAY_AUDIENCE = "warpy-gateway"
# Issuer name used in grant tokens.
CONTROL_ISSUER = "warpy-control"

# Longest lifetimes we accept, in seconds.
MAX_ASSERTION_LIFETIME = 300
MAX_OPERATION_LIFETIME = 60


class _Claims(BaseModel):
    # Keep unknown claims (like "nbf") instead of failing; we validate the ones we use.
    model_config = ConfigDict(extra="allow")


class Actor(BaseModel):
    """RFC 8693 ``act`` claim: who is acting. Nested ``act`` = the delegating parent."""

    sub: str  # deployment ID
    run: str  # run ID
    act: "Actor | None" = None

    def chain(self) -> list["Actor"]:
        """Return [this actor, its parent, grandparent, ...]."""
        actors, current = [], self
        while current is not None:
            actors.append(current)
            current = current.act
        return actors


class TaskAssertion(_Claims):
    """A business system vouches: this person may do this purpose on these resources.

    Only an issuer listed in the purpose's ``trusted_issuers`` can bind a purpose.
    A prompt can *ask* for a purpose; it can never produce one of these.
    """

    iss: str  # business system ID, e.g. "claims-system"
    aud: str = CONTROL_AUDIENCE
    sub: str  # principal ID, e.g. "maya"
    tenant: str
    purpose: str
    purpose_version: int
    resources: list[str]  # e.g. ["case:C-184"]
    recipients: list[str] = []  # extra destinations allowed for this task (must also be allowed by the purpose)
    iat: int
    exp: int
    jti: str


class ActorAssertion(_Claims):
    """A deployment proves who it is (private_key_jwt). Sent as RFC 8693 actor_token."""

    iss: str  # deployment ID
    sub: str  # deployment ID (same as iss)
    aud: str = CONTROL_AUDIENCE
    tenant: str
    iat: int
    exp: int
    jti: str


class BoundaryAssertion(_Claims):
    """An enforcement boundary proves who it is when it calls warpy-control."""

    iss: str  # boundary ID, e.g. "gateway-1"
    sub: str  # boundary ID
    aud: str = CONTROL_AUDIENCE
    iat: int
    exp: int
    jti: str


class GrantClaims(_Claims):
    """A per-task grant, issued by warpy-control, presented by an agent run at the gateway."""

    iss: str = CONTROL_ISSUER
    aud: str = GATEWAY_AUDIENCE
    sub: str  # principal ID, or "mandate:<mandate_id>" for unattended work
    tenant: str
    grant_id: str
    parent_grant_id: str | None = None
    root_grant_id: str
    act: Actor
    purpose: str
    purpose_version: int
    scope: Scope
    mandate_id: str | None = None
    iat: int
    exp: int
    jti: str


class OperationClaims(_Claims):
    """Credential for exactly one allowed tool operation, minted by the gateway.

    The tool server forwards it to the data service, which re-derives the allowed
    read from ``tool`` + ``args`` and re-checks the grant in its own replica.
    """

    iss: str  # gateway boundary ID
    aud: list[str]  # target services, e.g. ["claims-mcp", "claims-data"]
    sub: str
    tenant: str
    act: Actor
    grant_id: str
    operation_id: str
    purpose: str
    purpose_version: int
    tool: str  # "server/tool"
    args: dict  # canonical tool arguments that were approved
    resource: str | None = None
    recipient: str | None = None
    request_digest: str  # digest of {tool, args, resource, recipient}
    policy_version: str
    iat: int
    exp: int
    jti: str  # equals operation_id
