"""Unique IDs.

IDs look like ``grt_0193a1b2c3d4e5f6a7b8c9``: a short type prefix, then the
creation time in milliseconds (hex) so IDs sort roughly by age, then random hex.
"""

import secrets
import time

# Prefixes for every object type that gets a generated ID.
GRANT = "grt"
RUN = "run"
OPERATION = "op"
RECORD = "rec"
REVOCATION = "rvk"
SIGHTING = "sgt"
CHECKPOINT = "chk"
APPROVAL = "apr"
ANOMALY = "anm"
TOKEN = "jti"


def new_id(prefix: str) -> str:
    """Return a new unique ID with the given prefix, e.g. new_id("grt")."""
    millis = int(time.time() * 1000)
    return f"{prefix}_{millis:012x}{secrets.token_hex(5)}"
