"""How a boundary proves who it is to warpy-control, and how it fetches verification keys.

Every call a boundary makes to control (snapshot, stream, acks, evidence,
sightings) carries a fresh ``BoundaryAssertion`` JWT signed with the boundary's
own key (CONTRACTS §2). Control rejects a reused ``jti``, so we mint a new
assertion for every request instead of caching one.

``JwksCache`` keeps a JWKS document (control's issuer keys, or the boundary keys)
in memory. A token signed with a key we have not seen yet triggers a refetch, but
at most once every few seconds, so a flood of tokens with made-up ``kid`` values
cannot turn into a flood of requests to control.
"""

import logging
import threading
import time

import httpx
import jwt

from warpy.core import ids
from warpy.core.claims import CONTROL_AUDIENCE, BoundaryAssertion
from warpy.core.tokens import TYP_BOUNDARY, TokenError, sign_jwt, verify_jwt

log = logging.getLogger(__name__)

# Lifetime of a boundary assertion. Control accepts at most 300 s; 120 s leaves
# room for clock skew while keeping a leaked assertion short-lived.
ASSERTION_LIFETIME_SECONDS = 120


def boundary_assertion(boundary_id: str, key_pem: str) -> str:
    """Return a new BoundaryAssertion JWT for ``boundary_id`` (aud "warpy", 120 s, fresh jti)."""
    now = int(time.time())
    claims = BoundaryAssertion(
        iss=boundary_id,
        sub=boundary_id,
        aud=CONTROL_AUDIENCE,
        iat=now,
        exp=now + ASSERTION_LIFETIME_SECONDS,
        jti=ids.new_id(ids.TOKEN),
    )
    return sign_jwt(claims.model_dump(exclude_none=True), key_pem, kid=boundary_id, typ=TYP_BOUNDARY)


def boundary_headers(boundary_id: str, key_pem: str) -> dict[str, str]:
    """HTTP headers for one call from this boundary to control."""
    return {"Authorization": f"Bearer {boundary_assertion(boundary_id, key_pem)}"}


class JwksCache:
    """A JWKS document fetched from ``url`` and kept for ``ttl`` seconds.

    Thread-safe. If a refetch fails we keep using the keys we already have
    (a control outage must not invalidate every token at once; the replica's
    lease is what bounds how long a boundary decides without control). If we
    have never fetched any keys, verification fails, so the caller denies.
    """

    def __init__(
        self,
        url: str,
        ttl: float = 300.0,
        min_refetch_seconds: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url
        self.ttl = ttl
        self.min_refetch_seconds = min_refetch_seconds
        self._client = client or httpx.Client(timeout=5.0)
        self._lock = threading.Lock()
        self._jwks: dict | None = None
        self._fetched_at = 0.0  # last successful fetch
        self._attempted_at = 0.0  # last attempt, successful or not

    def get(self, kid: str | None = None) -> dict:
        """Return the JWKS, refetching if it is old or does not contain ``kid``."""
        with self._lock:
            now = time.monotonic()
            expired = self._jwks is None or now - self._fetched_at > self.ttl
            unknown_kid = kid is not None and not self._has_kid(kid)
            may_refetch = now - self._attempted_at >= self.min_refetch_seconds or self._jwks is None
            if (expired or unknown_kid) and may_refetch:
                self._fetch(now)
            if self._jwks is None:
                raise TokenError(f"no verification keys available from {self.url}")
            return self._jwks

    def verify(self, token: str, *, typ: str, audience: str | None, issuer: str | None = None) -> dict:
        """Verify ``token`` against this JWKS (see core.tokens.verify_jwt). Raises TokenError."""
        try:
            kid = jwt.get_unverified_header(token).get("kid")
        except jwt.PyJWTError as exc:
            raise TokenError(f"malformed token: {exc}") from exc
        return verify_jwt(token, self.get(kid), typ=typ, audience=audience, issuer=issuer)

    def _has_kid(self, kid: str) -> bool:
        return any(key.get("kid") == kid for key in (self._jwks or {}).get("keys", []))

    def _fetch(self, now: float) -> None:
        self._attempted_at = now
        try:
            response = self._client.get(self.url)
            response.raise_for_status()
            document = response.json()
            if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
                raise ValueError("response is not a JWKS document")
        except Exception as exc:  # network, HTTP status or JSON problems: keep the keys we have
            log.warning("could not fetch JWKS from %s: %s", self.url, exc)
            return
        self._jwks = document
        self._fetched_at = now


class StaticJwks:
    """A fixed JWKS with the same interface as JwksCache (for tests and fixed key sets)."""

    def __init__(self, jwks: dict) -> None:
        self._jwks = jwks

    def get(self, kid: str | None = None) -> dict:
        return self._jwks

    def verify(self, token: str, *, typ: str, audience: str | None, issuer: str | None = None) -> dict:
        return verify_jwt(token, self._jwks, typ=typ, audience=audience, issuer=issuer)
