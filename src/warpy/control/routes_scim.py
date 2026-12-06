"""SCIM 2.0 user provisioning, just enough for joiners and leavers.

The important part is offboarding: ``PATCH active=false`` disables the person
AND revokes every grant tree whose root subject is that person, in ONE
transaction. So the moment the IdP deprovisions someone, every boundary learns
both facts from the same commit.

Supported: create (upsert) a user, and PATCH ``active`` (``{"path": "active",
"value": false}`` or the path-less ``{"value": {"active": false}}`` form). Other
PATCH paths are rejected (400) rather than silently ignored.
"""

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from warpy.control import db, revocation, states
from warpy.control.auth import OperatorIdentity, require_operator
from warpy.control.outbox import append_event
from warpy.control.routes_registry import require_tenant
from warpy.control.store import Store, get_store
from warpy.core import events

router = APIRouter()
responder = require_operator("responder")

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
TENANT_ATTRIBUTE = "urn:warpy:tenant"


class ScimGroup(BaseModel):
    value: str


class ScimUserIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    userName: str
    active: bool = True
    groups: list[ScimGroup] = []
    tenant: str = Field(alias=TENANT_ATTRIBUTE)


def scim_user(principal: db.Principal) -> dict:
    return {
        "schemas": [USER_SCHEMA],
        "id": principal.id,
        "userName": principal.id,
        "active": principal.status == "active",
        "groups": [{"value": group} for group in principal.groups],
        TENANT_ATTRIBUTE: principal.tenant,
    }


def _as_bool(value: object) -> bool:
    """SCIM clients send booleans, and some send "True"/"False" strings."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    raise HTTPException(400, f"active must be a boolean, got {value!r}")


def requested_active(patch: dict) -> bool:
    """The ``active`` value a SCIM PatchOp sets. Anything else is unsupported (400)."""
    operations = patch.get("Operations")
    if not isinstance(operations, list) or not operations:
        raise HTTPException(400, "PatchOp needs Operations")
    active = None
    for operation in operations:
        if str(operation.get("op", "")).lower() not in ("replace", "add"):
            raise HTTPException(400, f"unsupported op {operation.get('op')!r}")
        path, value = operation.get("path"), operation.get("value")
        if path == "active":
            active = _as_bool(value)
        elif path is None and isinstance(value, dict) and set(value) == {"active"}:
            active = _as_bool(value["active"])
        else:
            raise HTTPException(400, f"unsupported PATCH path {path!r} (only 'active')")
    return active


@router.post("/scim/v2/Users", status_code=201)
def create_user(body: ScimUserIn, store: Store = Depends(get_store), _: OperatorIdentity = Depends(responder)) -> dict:
    """Create (or update) a person. ``active=false`` disables them exactly like a PATCH would."""
    with store.write() as session:
        require_tenant(session, body.tenant)
        principal = session.get(db.Principal, body.userName)
        if principal is not None and principal.tenant != body.tenant:
            raise HTTPException(409, f"user {body.userName!r} belongs to another tenant")
        if principal is None:
            principal = db.Principal(id=body.userName, tenant=body.tenant, kind="person")
            session.add(principal)
        principal.groups = [group.value for group in body.groups]
        if body.active:
            principal.status = "active"
            append_event(session, body.tenant, events.PRINCIPAL_UPDATED, states.principal_state(principal).model_dump(mode="json"))
        else:
            # Same as deprovisioning: disabled, and any grants they hold are revoked.
            revocation.disable_principal(session, principal, requested_by="scim")
        return scim_user(principal)


@router.patch("/scim/v2/Users/{user_id}")
def patch_user(
    user_id: str,
    patch: dict = Body(...),
    store: Store = Depends(get_store),
    operator: OperatorIdentity = Depends(responder),
) -> JSONResponse:
    active = requested_active(patch)
    with store.write() as session:
        principal = session.get(db.Principal, user_id)
        if principal is None:
            raise HTTPException(404, f"unknown user {user_id!r}")
        result = None
        if not active:
            result = revocation.disable_principal(session, principal, requested_by=f"scim:{operator.name}")
        elif principal.status != "active":
            principal.status = "active"  # re-enabling never restores revoked grants
            append_event(
                session, principal.tenant, events.PRINCIPAL_UPDATED, states.principal_state(principal).model_dump(mode="json")
            )
        body = scim_user(principal)
    if result is not None:
        body["urn:warpy:revocation"] = result.as_dict()
    return JSONResponse(body)
