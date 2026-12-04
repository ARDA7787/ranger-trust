"""Shared types and pure logic. Every other package imports from here.

Nothing in warpy.core does I/O (no HTTP, no database). That keeps it easy to test
and safe to import from any boundary.

    ids        unique ID helpers
    canonical  RFC 8785 JSON canonicalization and digests
    scope      grant scope and the delegation-narrowing rules
    tokens     ES256 keys, JWKS and JWT sign/verify
    claims     the claims inside every warpy token
    events     change-stream events (control -> boundaries)
    state      AuthorityState: what a boundary replica knows, and how events update it
    bundle     the compiled policy bundle and Ranger-style policy evaluation
    evidence   decision records, outcomes and the hash chain
"""
