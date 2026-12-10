"""warpy-control: the FastAPI app that wires every router together.

``create_app(settings)`` builds a self-contained app (its own Store, keys and
database connection), so ``warpy up``, the acceptance tests and unit tests can
each start as many independent control planes as they need.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from fastapi import Depends, FastAPI

from warpy.control import grants, outbox
from warpy.control import routes_anomalies, routes_bundles, routes_discovery, routes_evidence, routes_grants, routes_registry
from warpy.control import routes_scim, routes_stream, token_endpoint
from warpy.control.settings import ControlSettings
from warpy.control.store import Store, get_store


if TYPE_CHECKING:
    from warpy.ranger.pdp import RangerPdpClient


def create_app(settings: ControlSettings, *, ranger_client: RangerPdpClient | None = None) -> FastAPI:
    store = Store(settings)
    owns_ranger_client = ranger_client is None and settings.ranger_pdp_url is not None
    if owns_ranger_client:
        from warpy.ranger.pdp import RangerPdpClient

        token = settings.ranger_pdp_bearer_token
        ranger_client = RangerPdpClient(
            str(settings.ranger_pdp_url), bearer_token=token.get_secret_value() if token else None
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            yield
        finally:
            store.close()
            if owns_ranger_client and ranger_client is not None:
                ranger_client.close()

    app = FastAPI(title="warpy-control", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.store = store
    app.state.ranger_client = ranger_client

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
        routes_anomalies,
        routes_discovery,
        routes_scim,
    ):
        app.include_router(module.router)
    return app
