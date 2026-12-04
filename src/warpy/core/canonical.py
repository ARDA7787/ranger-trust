"""RFC 8785 JSON canonicalization and digests.

The gateway, the data boundary and the approval flow must all agree on *exactly*
which request was decided. We get that by turning a JSON value into one canonical
byte string (sorted keys, fixed number formatting, no whitespace) and hashing it.
"""

import hashlib

import rfc8785


def canonical_json(value) -> bytes:
    """Return the RFC 8785 canonical bytes for a JSON-compatible value."""
    return rfc8785.dumps(value)


def digest(value) -> str:
    """Return ``"sha256:<hex>"`` of the canonical form of ``value``."""
    return "sha256:" + hashlib.sha256(canonical_json(value)).hexdigest()
