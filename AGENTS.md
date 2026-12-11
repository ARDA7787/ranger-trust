# AGENTS.md: how we build warpy together

Every agent (and every human) working in this repo follows these rules. Several
agents work **at the same time**, each in its own area. The rules exist so their
work fits together without surprises.

## 1. What we are building

Warpy answers one question for every protected tool call and data read:

> Can agent A, acting for human H, for purpose P, call tool T or read data D **now**?

It replaces one shared agent credential with per-task **grants** that can be
revoked one at a time (cascading to delegated children within 30 s), enforced at
the tool gateway AND at the data boundary, with an unsampled, hash-chained
evidence trail that joins it all up.

Read before you write any code:

1. `WARPY_PLAN.md`: the design and why.
2. `docs/CONTRACTS.md`: the exact APIs, tokens, events and reason codes. **Code to it.**
3. `src/warpy/core/`: shared types and pure logic. Import it; never copy it.

## 2. Branches and pushing

- `master`: the default branch for reviewed code. The repo owner merges releases from `dev` after review.
- `dev`: the shared branch for development and experimental commits. The lead integrates and pushes tested changes.
- Use local `agent/<area>` branches and isolated worktrees for parallel work. Retire each local branch after integration and verification.

Workflow:

1. Commit **small**: one logical change per commit (a new module, a new endpoint, its tests).
2. Run the area tests and give the lead your local commit SHA. The lead pushes the combined changes to `dev`.
3. Preserve published history.
4. Use `git fetch origin` and `git merge origin/dev` to bring shared changes into your local branch.

Commit message format: `<area>: <imperative summary>`, e.g. `control: add recursive grant revocation`.
Credit only actual contributors.

## 3. Who owns what

You may only create or edit files in the areas you own. Read anything.

| Area (branch) | Owns |
|---|---|
| `lead` (dev) | `pyproject.toml`, `uv.lock`, `src/warpy/core/**`, `tests/core/**`, `docs/CONTRACTS.md`, `AGENTS.md`, `CLAUDE.md` |
| `control` | `src/warpy/control/**`, `tests/control/**` |
| `enforce` | `src/warpy/enforce/**`, `tests/enforce/**` |
| `ranger` | `src/warpy/ranger/**`, `tests/ranger/**`, `deploy/**`, `docs/adr/**`, `docs/formats/**` |
| `reference` | `src/warpy/sdk/**`, `src/warpy/reference/**` (except `governance.yaml`, which the lead owns), `src/warpy/stack.py`, `tests/sdk/**`, `tests/reference/**` |
| `cli` | `src/warpy/cli/**`, `tests/cli/**`, `acceptance/**`, `bench/**`, `README.md`, `docs/*.md` (except CONTRACTS.md) |

**Need a change outside your area?** (a new dependency, a contract change, a fix in
`core`): do not make it. Write it under `## Requests for the lead` in your final
report, with the exact change you need. Meanwhile, work around it inside your own
area if you can, e.g. with a small local helper you can delete later.

## 4. Code style: simple first

The owner reads all of this code, so readability beats cleverness every time.

- Plain functions and small classes. No metaclasses, no decorator magic, no plugin frameworks, no deep inheritance.
- Synchronous code. FastAPI endpoints are plain `def`. Use a `threading.Thread` for background work. No asyncio unless a library forces it.
- Pydantic v2 models for data on the wire. SQLAlchemy 2 (ORM, `Mapped[...]`) for the database. httpx for HTTP clients.
- One module = one job, ideally under ~300 lines. A file name should say what it does.
- Every module starts with a docstring saying what it does and **why**. Comment the non-obvious *why*, not the obvious *what*.
- Clear names over short names. No abbreviations that are not already in the contracts.
- Type hints on every function signature.
- Errors: raise specific exceptions with useful messages. Never swallow an exception silently.
- **Fail closed.** If a check cannot be completed (missing data, stale replica, unreachable dependency, unwritable log), the answer is **deny**. Never "allow by default".
- No premature generality. Build what CONTRACTS.md asks for, not a framework for the future.

## 5. Tests

- Your tests live in `tests/<area>/`. Run them with `uv run pytest tests/<area>`.
- Write tests along with the code; every endpoint and every deny reason needs at least one test.
- Unit tests must run offline, in a few seconds, without Docker. Use `tmp_path` for files and SQLite.
  Mark tests that need the Docker stack with `@pytest.mark.docker`.
- For HTTP tests use FastAPI's `TestClient`. If you need a real server (SSE, multi-component),
  start uvicorn in a thread on a free port and shut it down in the fixture.
- Never weaken a test to make it pass. If the contract makes a test impossible, report it.

## 6. Environment

- Python 3.13, managed by `uv`. All dependencies are already in `pyproject.toml`.
  Do not run `uv add` or edit `pyproject.toml`: ask the lead instead.
- `uv sync` installs everything; `uv run <cmd>` runs inside the venv.
- The reference stack connects to Ranger Admin, Ranger PDP, Trino, and PostgreSQL.
  See `deploy/README.md` for the Compose setup and Keycloak fixture. GitHub Actions
  runs the live reference checks. Unit tests stay offline.

## 7. Security rules

- Never commit secrets, private keys, or tokens. Dev keys are generated at start-up.
- Never log full tokens. Log the `jti` or grant ID instead.
- Treat everything from the network as untrusted: validate with Pydantic, verify every JWT.
- Tenant isolation everywhere: every query filters by tenant, and every check compares tenants.

## 8. Definition of done (per area)

1. Everything CONTRACTS.md assigns to your area exists and behaves as written.
2. `uv run pytest tests/<area>` passes.
3. Each module has a docstring, and the code reads simply.
4. All work is committed in small commits and handed to the lead for integration on `dev`.
5. Your final report lists what is done, what is not, how to run it, and any requests for the lead.
