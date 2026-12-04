"""ES256 keys, JWKS and JWT signing/verification.

Every warpy token is a JWT signed with ES256 (ECDSA P-256). The JWT header
carries ``kid`` (which key signed it) and ``typ`` (which kind of token it is),
so a grant token can never be accepted where an operation credential is expected.
"""

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

# Token kinds, carried in the JWT "typ" header.
TYP_TASK_ASSERTION = "warpy-task+jwt"  # business system -> control: "maya may work on C-184 for claim-review"
TYP_ACTOR = "warpy-actor+jwt"  # deployment -> control: private_key_jwt proving which deployment is asking
TYP_BOUNDARY = "warpy-boundary+jwt"  # boundary -> control: proves which enforcement boundary is calling
TYP_GRANT = "warpy-grant+jwt"  # control -> agent run: the per-task grant, presented at the gateway
TYP_OPERATION = "warpy-op+jwt"  # gateway -> tool/data service: credential for exactly one allowed operation

# RFC 8693 token-exchange identifiers used at POST /oauth/token.
GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
TOKEN_TYPE_TASK_ASSERTION = "urn:warpy:token-type:task-assertion"
TOKEN_TYPE_MANDATE = "urn:warpy:token-type:mandate"
TOKEN_TYPE_GRANT = "urn:warpy:token-type:grant"
TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"

ALGORITHM = "ES256"
CLOCK_LEEWAY_SECONDS = 5


class TokenError(Exception):
    """The token is malformed, expired, signed by an unknown key, or of the wrong kind."""


def generate_private_key_pem() -> str:
    """Create a new P-256 private key and return it as a PEM string."""
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def public_jwk(private_key_pem: str, kid: str) -> dict:
    """Return the public JWK (as a dict) for a PEM private key, tagged with ``kid``."""
    private_key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "alg": ALGORITHM, "use": "sig"})
    return jwk


def make_jwks(*jwks: dict) -> dict:
    """Wrap public JWKs into a JWKS document: {"keys": [...]}."""
    return {"keys": list(jwks)}


def sign_jwt(claims: dict, private_key_pem: str, kid: str, typ: str) -> str:
    """Sign ``claims`` with ES256 and return the compact JWT string."""
    return jwt.encode(claims, private_key_pem, algorithm=ALGORITHM, headers={"kid": kid, "typ": typ})


def unverified_claims(token: str) -> dict:
    """Read claims WITHOUT checking the signature. Only for routing (e.g. finding the issuer)."""
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise TokenError(f"malformed token: {exc}") from exc


def verify_jwt(token: str, jwks: dict, *, typ: str, audience: str | None, issuer: str | None = None) -> dict:
    """Verify signature, ``typ``, expiry, audience and (optionally) issuer. Return the claims.

    ``audience=None`` skips the audience check; use it only for tokens that carry
    no ``aud``. Raises TokenError on any problem.
    """
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenError(f"malformed token: {exc}") from exc
    if header.get("typ") != typ:
        raise TokenError(f"wrong token type {header.get('typ')!r}, expected {typ!r}")
    key_dict = next((k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")), None)
    if key_dict is None:
        raise TokenError(f"unknown signing key {header.get('kid')!r}")
    try:
        return jwt.decode(
            token,
            jwt.PyJWK(key_dict).key,
            algorithms=[ALGORITHM],
            audience=audience,
            issuer=issuer,
            leeway=CLOCK_LEEWAY_SECONDS,
            options={"require": ["exp", "iat"], "verify_aud": audience is not None},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc
