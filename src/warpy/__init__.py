"""Warpy: open-source AI agent governance on Apache Ranger.

Warpy answers one question for every protected tool call and data read:

    Can agent A, acting for human H, for purpose P, call tool T or read data D now?

Package map (see AGENTS.md for who owns what):

    warpy.core     shared types and pure logic every component agrees on
    warpy.control  control plane: registry, grants + token issuer, revocation stream, evidence
    warpy.enforce  enforcement library: replica + lease, decide(), local evidence log, gateway
    warpy.ranger   governance.yaml compiler, Ranger service definition and admin sync
    warpy.sdk      runtime SDK (GovernedRun, delegate) and the LangGraph adapter
    warpy.cli      the `warpy` command line
"""

__version__ = "0.1.0"
