"""Operation credentials: a token for exactly one allowed tool call (CONTRACTS §5).

After the gateway allows a call, it does not forward the agent's grant token.
It mints a short credential bound to this one operation (tool, canonical
arguments, resource, recipient, request digest) and signs it with its own
boundary key. The tool server forwards it unchanged to the data service, which
re-derives the allowed read from it and re-checks the grant in its own replica.

Lifetime: at most 60 s, and never past the earliest expiry in the grant chain,
so a credential cannot outlive the authority it came from.
"""

import time

import jwt
from pydantic import ValidationError

from warpy.core.bundle import ToolManifest
from warpy.core.claims import MAX_OPERATION_LIFETIME, GrantClaims, OperationClaims
from warpy.core.tokens import CLOCK_LEEWAY_SECONDS, TYP_OPERATION, TokenError, sign_jwt, verify_jwt


def mint_operation_credential(
    *,
    boundary_id: str,
    key_pem: str,
    grant: GrantClaims,
    operation_id: str,
    server: str,
    tool_name: str,
    tool: ToolManifest | None,
    args: dict,
    resource: str | None,
    recipient: str | None,
    request_digest: str,
    policy_version: str,
    chain_expires_at: float,
    now: float | None = None,
) -> str:
    """Return a signed OperationClaims JWT (typ warpy-op+jwt, kid = boundary ID)."""
    now = time.time() if now is None else now
    claims = OperationClaims(
        iss=boundary_id,
        aud=list(tool.audiences) if tool is not None and tool.audiences else [server],
        sub=grant.sub,
        tenant=grant.tenant,
        act=grant.act,
        grant_id=grant.grant_id,
        operation_id=operation_id,
        purpose=grant.purpose,
        purpose_version=grant.purpose_version,
        tool=f"{server}/{tool_name}",
        args=args,
        resource=resource,
        recipient=recipient,
        request_digest=request_digest,
        policy_version=policy_version,
        iat=int(now),
        exp=int(min(now + MAX_OPERATION_LIFETIME, chain_expires_at)),
        jti=operation_id,
    )
    return sign_jwt(claims.model_dump(mode="json", exclude_none=True), key_pem, kid=boundary_id, typ=TYP_OPERATION)


def verify_operation_credential(token: str, jwks: dict, audience: str) -> OperationClaims:
    """Verify signature, typ, audience (must contain ``audience``) and expiry.

    Also checks what the generic JWT check cannot: the signer (``kid``) is the
    issuer, ``jti`` equals the operation ID, and the lifetime is at most 60 s.
    Raises TokenError on any problem.
    """
    verified = verify_jwt(token, jwks, typ=TYP_OPERATION, audience=audience)
    try:
        claims = OperationClaims.model_validate(verified)
    except ValidationError as exc:
        raise TokenError(f"credential claims are malformed: {exc}") from exc
    kid = jwt.get_unverified_header(token).get("kid")
    if claims.iss != kid:
        raise TokenError(f"credential issuer {claims.iss!r} does not match its signing key {kid!r}")
    if claims.jti != claims.operation_id:
        raise TokenError("credential jti does not match its operation_id")
    if claims.exp - claims.iat > MAX_OPERATION_LIFETIME + CLOCK_LEEWAY_SECONDS:
        raise TokenError("credential lifetime exceeds 60 seconds")
    return claims
