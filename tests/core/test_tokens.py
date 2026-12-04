"""JWT signing/verification and canonical digests."""

import time

import pytest

from warpy.core.canonical import canonical_json, digest
from warpy.core.claims import Actor, GrantClaims
from warpy.core.scope import Scope
from warpy.core.tokens import (
    TYP_GRANT,
    TYP_OPERATION,
    TokenError,
    generate_private_key_pem,
    make_jwks,
    public_jwk,
    sign_jwt,
    verify_jwt,
)

KEY = generate_private_key_pem()
JWKS = make_jwks(public_jwk(KEY, "k1"))


def grant_claims(**overrides) -> dict:
    now = int(time.time())
    claims = GrantClaims(
        sub="maya",
        tenant="acme",
        grant_id="grt_1",
        root_grant_id="grt_1",
        act=Actor(sub="dep-claims-assistant", run="run_1"),
        purpose="claim-review",
        purpose_version=3,
        scope=Scope(tools=["claims/get_claim"]),
        iat=now,
        exp=now + 60,
        jti="jti_1",
    ).model_dump(exclude_none=True)
    claims.update(overrides)
    return claims


def test_round_trip():
    token = sign_jwt(grant_claims(), KEY, "k1", TYP_GRANT)
    claims = GrantClaims.model_validate(verify_jwt(token, JWKS, typ=TYP_GRANT, audience="warpy-gateway"))
    assert claims.act.sub == "dep-claims-assistant"
    assert claims.scope.tools == ["claims/get_claim"]


def test_wrong_type_is_rejected():
    token = sign_jwt(grant_claims(), KEY, "k1", TYP_GRANT)
    with pytest.raises(TokenError, match="wrong token type"):
        verify_jwt(token, JWKS, typ=TYP_OPERATION, audience="warpy-gateway")


def test_wrong_audience_expired_and_unknown_key_are_rejected():
    with pytest.raises(TokenError):
        verify_jwt(sign_jwt(grant_claims(), KEY, "k1", TYP_GRANT), JWKS, typ=TYP_GRANT, audience="other")
    expired = grant_claims(iat=int(time.time()) - 120, exp=int(time.time()) - 60)
    with pytest.raises(TokenError):
        verify_jwt(sign_jwt(expired, KEY, "k1", TYP_GRANT), JWKS, typ=TYP_GRANT, audience="warpy-gateway")
    other_key = generate_private_key_pem()
    with pytest.raises(TokenError, match="unknown signing key"):
        verify_jwt(sign_jwt(grant_claims(), other_key, "k2", TYP_GRANT), JWKS, typ=TYP_GRANT, audience="warpy-gateway")


def test_forged_signature_is_rejected():
    forged_key = generate_private_key_pem()
    token = sign_jwt(grant_claims(), forged_key, "k1", TYP_GRANT)  # claims to be k1
    with pytest.raises(TokenError):
        verify_jwt(token, JWKS, typ=TYP_GRANT, audience="warpy-gateway")


def test_actor_chain():
    actor = Actor(sub="dep-doc-specialist", run="run_2", act=Actor(sub="dep-claims-assistant", run="run_1"))
    assert [a.sub for a in actor.chain()] == ["dep-doc-specialist", "dep-claims-assistant"]


def test_canonical_digest_ignores_key_order():
    assert canonical_json({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'
    assert digest({"a": 1, "b": 2}) == digest({"b": 2, "a": 1})
    assert digest({"a": 1}) != digest({"a": 2})
