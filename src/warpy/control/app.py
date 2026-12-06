"""warpy-control: the FastAPI app that wires every router together.

``create_app(settings)`` builds a self-contained app (its own Store, keys and
database connection), so ``warpy up``, the acceptance tests and unit tests can
each start as many independent control planes as they need.
"""

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from warpy.control import grants, outbox
from warpy.control import routes_bundles, routes_discovery, routes_evidence, routes_grants, routes_registry
from warpy.control import routes_scim, routes_stream, token_endpoint
from warpy.control.settings import ControlSettings
from warpy.control.store import Store, get_store


def create_app(settings: ControlSettings) -> FastAPI:
    store = Store(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Starlette lifespans are async by design; this one only closes the store.
        yield
        store.close()

    app = FastAPI(title="warpy-control", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.store = store

    @app.get("/healthz")
    def healthz(store: Store = Depends(get_store)) -> dict:
        with store.read() as session:
            return {"ok": True, "head_seq": outbox.head_seq(session)}

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        """Public key(s) that verify warpy grant tokens."""
        return grants.issuer_jwks(settings)

    for module in (
        token_endpoint,
        routes_registry,
        routes_grants,
        routes_bundles,
        routes_stream,
        routes_evidence,
        routes_discovery,
        routes_scim,
    ):
        app.include_router(module.router)
    return app
