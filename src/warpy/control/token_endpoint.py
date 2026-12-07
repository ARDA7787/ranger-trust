"""``POST /oauth/token``: RFC 8693 token exchange (CONTRACTS.md section 3).

The request is form-encoded. We parse the body ourselves with the standard
library instead of FastAPI's ``Form`` (which needs the python-multipart package);
reading a request body in Starlette must be awaited, so that one small dependency
is ``async``. The endpoint itself is a plain ``def``.

Errors are RFC 6749 style: ``400 {"error", "error_description"}``.
"""

from urllib.parse import parse_qsl

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from warpy.control import grants
from warpy.control.grants import INVALID_REQUEST, ExchangeError
from warpy.control.store import Store, get_store
from warpy.core.tokens import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_GRANT,
    TOKEN_TYPE_JWT,
    TOKEN_TYPE_MANDATE,
    TOKEN_TYPE_TASK_ASSERTION,
)

router = APIRouter()


async def form_fields(request: Request) -> dict[str, str]:
    """The urlencoded request body as a dict (last value wins for repeated fields)."""
    body = await request.body()
    try:
        return dict(parse_qsl(body.decode("utf-8"), keep_blank_values=True))
    except UnicodeDecodeError:
        return {}


def oauth_error(error: str, description: str) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=400)


@router.post("/oauth/token")
def token_exchange(
    request: Request, form: dict[str, str] = Depends(form_fields), store: Store = Depends(get_store)
) -> JSONResponse:
    """Exchange a task assertion, mandate ID or parent grant for a new grant token."""
    if form.get("grant_type") != GRANT_TYPE_TOKEN_EXCHANGE:
        return oauth_error(INVALID_REQUEST, "grant_type must be token-exchange")
    subject_token = form.get("subject_token")
    actor_token = form.get("actor_token")
    if not subject_token or not actor_token:
        return oauth_error(INVALID_REQUEST, "subject_token and actor_token are required")
    if form.get("actor_token_type") != TOKEN_TYPE_JWT:
        return oauth_error(INVALID_REQUEST, f"actor_token_type must be {TOKEN_TYPE_JWT}")
    subject_type = form.get("subject_token_type")
    scope, run_id = form.get("scope") or None, form.get("run_id") or None
    try:
        if subject_type == TOKEN_TYPE_GRANT:
            issued = grants.issue_delegated(store, request.app.state.ranger_client, subject_token, actor_token, scope, run_id)
        else:
            issue = {
                TOKEN_TYPE_TASK_ASSERTION: grants.issue_from_task_assertion,
                TOKEN_TYPE_MANDATE: grants.issue_from_mandate,
            }.get(subject_type)
            if issue is None:
                return oauth_error(INVALID_REQUEST, "unsupported subject_token_type")
            with store.write() as session:
                issued = issue(session, store.settings, subject_token, actor_token, scope, run_id)
    except ExchangeError as exc:
        return oauth_error(exc.error, exc.description)
    return JSONResponse(
        {
            "access_token": issued.token,
            "issued_token_type": TOKEN_TYPE_GRANT,
            "token_type": "Bearer",
            "expires_in": issued.expires_in,
            "grant_id": issued.grant.id,
            "run_id": issued.grant.run_id,
        }
    )
