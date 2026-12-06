"""Settings for warpy-control.

One plain Pydantic model so ``warpy up``, the acceptance tests and a production
deployment all configure control the same way. Missing keys are generated at
start-up (dev only): nothing secret ever has to be committed, and a key that is
generated in memory disappears with the process.
"""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from pydantic import AnyHttpUrl, BaseModel, SecretStr

from warpy.core.tokens import generate_private_key_pem

ROLES = ("viewer", "author", "approver", "responder")


def generate_ed25519_key_pem() -> str:
    """Create a new Ed25519 private key (for signing evidence checkpoints) as PEM."""
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def dev_operator_tokens() -> dict[str, dict[str, str]]:
    """The local development operator tokens listed in CONTRACTS.md section 2.

    Never use these outside a local stack: they are public.
    """
    return {
        "dev-author": {"name": "alice", "role": "author"},
        "dev-approver": {"name": "bob", "role": "approver"},
        "dev-responder": {"name": "rita", "role": "responder"},
        "dev-viewer": {"name": "vic", "role": "viewer"},
        "dev-claims-system": {"name": "claims-system", "role": "responder"},
    }


class ControlSettings(BaseModel):
    """Configuration for one warpy-control process.

    ``database_url``: SQLAlchemy URL. SQLite by default; Postgres works with
    ``postgresql+psycopg://...``.
    ``issuer_key_pem``: ES256 key that signs grant tokens (generated if None).
    ``evidence_key_pem``: Ed25519 key that signs evidence checkpoints (generated if None).
    ``operator_tokens``: operator bearer token -> {"name", "role"}.
    ``heartbeat_seconds``: how often the SSE stream sends a heartbeat.
    ``ranger_pdp_url``: Ranger PDP base URL. Delegation is denied without Ranger.
    ``ranger_pdp_bearer_token``: optional credential for the configured PDP.
    """

    database_url: str = "sqlite:///.warpy/control.db"
    issuer_key_pem: str | None = None
    issuer_kid: str = "warpy-1"
    evidence_key_pem: str | None = None
    operator_tokens: dict[str, dict[str, str]] = {}
    heartbeat_seconds: float = 1.0
    ranger_pdp_url: AnyHttpUrl | None = None
    ranger_pdp_bearer_token: SecretStr | None = None

    def model_post_init(self, context: object) -> None:
        # Generate missing keys once, so every part of the app sees the same key.
        if self.issuer_key_pem is None:
            self.issuer_key_pem = generate_private_key_pem()
        if self.evidence_key_pem is None:
            self.evidence_key_pem = generate_ed25519_key_pem()
        for token, identity in self.operator_tokens.items():
            if identity.get("role") not in ROLES or not identity.get("name"):
                raise ValueError(f"operator token {token[:4]}...: needs a name and a role in {ROLES}")
