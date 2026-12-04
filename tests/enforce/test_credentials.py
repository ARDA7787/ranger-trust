"""Operation credentials: audience, expiry capping, and verification."""

import time

import pytest

from warpy.core.claims import Actor, GrantClaims
from warpy.core.scope import Scope
from warpy.core.tokens import TYP_OPERATION, TokenError, generate_private_key_pem, make_jwks, public_jwk, sign_jwt, unverified_claims
from warpy.enforce.credentials import mint_operation_credential, verify_operation_credential

from tests.enforce.fixtures import acme_bundle

KEY = generate_private_key_pem()
JWKS = make_jwks(public_jwk(KEY, "gateway-1"))
NOW = time.time()
GRANT = GrantClaims(
    sub="maya", tenant="acme", grant_id="g-maya", root_grant_id="g-maya", act=Actor(sub="dep-claims-assistant", run="run-maya"),
    purpose="claim-review", purpose_version=3, scope=Scope(), iat=int(NOW), exp=int(NOW) + 3600, jti="j1",
)


def mint(tool=None, chain_expires_at=NOW + 3600, **extra) -> str:
    return mint_operation_credential(
        boundary_id="gateway-1", key_pem=KEY, grant=GRANT, operation_id="op_1", server="claims", tool_name="get_claim",
        tool=tool, args={"case_id": "C-184"}, resource="case:C-184", recipient="agent", request_digest="sha256:x",
        policy_version="v1", chain_expires_at=chain_expires_at, now=NOW, **extra,
    )


def test_audience_is_tool_audiences():
    claims = verify_operation_credential(mint(acme_bundle().tools["claims/get_claim"]), JWKS, "claims-data")
    assert claims.aud == ["claims-mcp", "claims-data"]
    assert claims.jti == claims.operation_id == "op_1"
    assert claims.iss == "gateway-1" and claims.tool == "claims/get_claim"


def test_audience_defaults_to_server():
    token = mint(None)
    assert unverified_claims(token)["aud"] == ["claims"]
    with pytest.raises(TokenError):
        verify_operation_credential(token, JWKS, "claims-data")


def test_exp_is_at_most_60_seconds():
    assert unverified_claims(mint())["exp"] == int(NOW + 60)


def test_exp_is_capped_by_the_grant_chain():
    assert unverified_claims(mint(chain_expires_at=NOW + 10))["exp"] == int(NOW + 10)


def test_expired_credential_is_rejected():
    with pytest.raises(TokenError):
        verify_operation_credential(mint(chain_expires_at=NOW - 60), JWKS, "claims")


def test_issuer_must_match_signing_key():
    claims = unverified_claims(mint(acme_bundle().tools["claims/get_claim"]))
    forged = sign_jwt({**claims, "iss": "gateway-2"}, KEY, kid="gateway-1", typ=TYP_OPERATION)
    with pytest.raises(TokenError):
        verify_operation_credential(forged, JWKS, "claims-data")


def test_grant_token_type_is_not_an_operation_credential():
    claims = unverified_claims(mint(acme_bundle().tools["claims/get_claim"]))
    wrong_type = sign_jwt(claims, KEY, kid="gateway-1", typ="warpy-grant+jwt")
    with pytest.raises(TokenError):
        verify_operation_credential(wrong_type, JWKS, "claims-data")
