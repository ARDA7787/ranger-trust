# warpy

Open-source AI agent governance on Apache Ranger.

Warpy decides, for every protected tool call and data read:

> Can agent A, acting for human H, for purpose P, call tool T or read data D **now**?

It replaces one shared agent credential with per-task grants that you can revoke
one at a time. Revocation cascades to delegated child agents. Grants are enforced
at the tool gateway and at the data boundary, and every decision is recorded as
hash-chained evidence you can trace end to end.

- Design: [WARPY_PLAN.md](WARPY_PLAN.md)
- Component contracts: [docs/CONTRACTS.md](docs/CONTRACTS.md)
- How we build: [AGENTS.md](AGENTS.md)

```bash
uv sync
uv run pytest
```

Status: under active development on the `dev` branch.
