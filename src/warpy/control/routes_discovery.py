"""Discovery and coverage: sightings, routes and runtime events.

* Sightings: activity a boundary saw but could not attribute (no or invalid
  token). They stay visible so unmanaged agents can be found.
* Routes: every path to a protected system and whether warpy enforces it,
  only observes it, or does not know (honest coverage).
* Runtime events: runs report started / finished / resumed / checkpoint. They
  keep ``last_seen`` current, so idle deployments and short-lived children show up.
"""

import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select

from warpy.control import db, states
from warpy.control.auth import AuthError, OperatorIdentity, bearer_token, require_boundary, require_operator, verify_actor
from warpy.control.outbox import append_event
from warpy.control.routes_registry import require_tenant
from warpy.control.store import Store, get_store
from warpy.core import events, ids

router = APIRouter()
viewer = require_operator("viewer")
responder = require_operator("responder")


class SightingIn(BaseModel):
    tenant: str
    source: str
    kind: str
    detail: dict = {}


class RouteIn(BaseModel):
    id: str
    tenant: str
    kind: Literal["gateway", "direct", "queue", "job"]
    target: str
    credential: str
    coverage: Literal["enforced", "observable", "unknown"]
    evidence: str = ""


class RuntimeEventIn(BaseModel):
    run_id: str
    type: Literal["started", "finished", "resumed", "checkpoint"]
    detail: dict = {}


@router.post("/v1/sightings")
def record_sighting(body: SightingIn, store: Store = Depends(get_store), boundary_id: str = Depends(require_boundary)) -> dict:
    sighting_id = ids.new_id(ids.SIGHTING)
    with store.write() as session:
        session.add(
            db.Sighting(
                id=sighting_id,
                tenant=body.tenant,
                boundary_id=boundary_id,
                source=body.source,
                kind=body.kind,
                detail=body.detail,
                at=time.time(),
            )
        )
    return {"id": sighting_id}


@router.get("/v1/sightings")
def list_sightings(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    with store.read() as session:
        rows = session.scalars(select(db.Sighting).where(db.Sighting.tenant == tenant).order_by(db.Sighting.at))
        return [
            {
                "id": r.id,
                "tenant": r.tenant,
                "boundary_id": r.boundary_id,
                "source": r.source,
                "kind": r.kind,
                "detail": r.detail,
                "at": r.at,
            }
            for r in rows
        ]


@router.post("/v1/routes")
def upsert_route(body: RouteIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    with store.write() as session:
        require_tenant(session, body.tenant)
        route = session.get(db.Route, body.id)
        if route is not None and route.tenant != body.tenant:
            raise HTTPException(409, f"route {body.id!r} belongs to another tenant")
        if route is None:
            route = db.Route(id=body.id, tenant=body.tenant)
            session.add(route)
        route.kind, route.target, route.credential = body.kind, body.target, body.credential
        route.coverage, route.evidence = body.coverage, body.evidence
    return body.model_dump()


@router.get("/v1/routes")
def list_routes(tenant: str, store: Store = Depends(get_store), _: OperatorIdentity = Depends(viewer)) -> list[dict]:
    with store.read() as session:
        rows = session.scalars(select(db.Route).where(db.Route.tenant == tenant).order_by(db.Route.id))
        return [
            RouteIn(
                id=r.id, tenant=r.tenant, kind=r.kind, target=r.target, credential=r.credential,
                coverage=r.coverage, evidence=r.evidence,
            ).model_dump()
            for r in rows
        ]


@router.post("/v1/runtime-events")
def runtime_event(body: RuntimeEventIn, request: Request, store: Store = Depends(get_store)) -> dict:
    """A deployment reports on one of its runs (auth: its ActorAssertion as bearer token).

    ``started`` for an unknown run registers it (unbound; a later token exchange
    may bind it with ``run_id``). ``finished`` ends the run (``run.updated``).
    """
    token = bearer_token(request)
    now = time.time()
    try:
        with store.write() as session:
            _, deployment = verify_actor(session, token)
            deployment.last_seen = now
            run = session.get(db.Run, body.run_id)
            if run is None:
                if body.type != "started":
                    raise HTTPException(404, f"unknown run {body.run_id!r}")
                if deployment.status != "active":
                    raise HTTPException(403, f"deployment {deployment.id} is {deployment.status}")
                run = db.Run(
                    id=body.run_id, tenant=deployment.tenant, deployment_id=deployment.id, status="active", created_at=now
                )
                session.add(run)
                session.flush()
                append_event(session, run.tenant, events.RUN_UPDATED, states.run_state(run).model_dump(mode="json"))
            elif run.deployment_id != deployment.id:
                raise HTTPException(403, "run belongs to another deployment")
            elif body.type == "finished" and run.status == "active":
                run.status = "finished"
                append_event(session, run.tenant, events.RUN_UPDATED, states.run_state(run).model_dump(mode="json"))
            session.add(
                db.RuntimeEvent(
                    tenant=deployment.tenant,
                    deployment_id=deployment.id,
                    run_id=body.run_id,
                    type=body.type,
                    detail=body.detail,
                    at=now,
                )
            )
            status = run.status
    except AuthError as exc:
        raise HTTPException(401, str(exc)) from exc
    return {"ok": True, "run_id": body.run_id, "status": status}
