"""Submit one authorized read to Trino with a short-lived, grant-bound identity."""

import logging
import re
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

import httpx
from pydantic import BaseModel, ValidationError
from sqlalchemy import bindparam, create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from warpy.core.bundle import PolicyBundle
from warpy.core.canonical import digest
from warpy.core.tokens import sign_jwt
from warpy.enforce.data import ReadDecision, ReadRequest

log = logging.getLogger(__name__)
TRINO_ISSUER = "warpy-trino"
_REVISION_LEASE_SECONDS = 2.0
_IDENTITY_PART = re.compile(r"[a-zA-Z0-9_-]+")
_IDENTIFIER = re.compile(r"[a-z_][a-z0-9_]*")
_ERROR_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,79}")
_BINDING_TABLE = """
CREATE TABLE IF NOT EXISTS public.read_bindings (
    read_principal TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    dataset TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    grant_id TEXT NOT NULL,
    read_operation_id TEXT NOT NULL,
    parent_operation_id TEXT NOT NULL,
    request_digest TEXT NOT NULL
)
"""


class TrinoReadError(RuntimeError):
    """The native read or policy verification did not complete."""


@dataclass(frozen=True)
class TrinoResult:
    query_id: str
    rows: list[dict]


class QueryColumn(BaseModel):
    name: str


class QueryPage(BaseModel):
    """Fields needed to follow an authenticated Trino statement."""

    id: str
    nextUri: str | None = None
    columns: list[QueryColumn] | None = None
    data: list[list] = []
    error: dict | None = None


class TrinoReader:
    """Run exact read projections and leave row filters and masks to Ranger in Trino."""

    def __init__(
        self,
        url: str,
        *,
        private_key_pem: str,
        ca_file: str,
        bindings_database_url: str,
        client: httpx.Client | None = None,
        bindings_engine: Engine | None = None,
    ) -> None:
        self.url = httpx.URL(url)
        if self.url.scheme != "https" or not self.url.host or self.url.username or self.url.password:
            raise ValueError("Trino requires an HTTPS URL without embedded credentials")
        self.private_key_pem = private_key_pem
        self.engine = bindings_engine or create_engine(bindings_database_url)
        self.http = client or httpx.Client(verify=ssl.create_default_context(cafile=ca_file))
        self._owns_engine = bindings_engine is None
        self._owns_http = client is None
        self._revision_lock = threading.Lock()
        self._verified_revisions: dict[str, tuple[str, float]] = {}

    def initialize(self) -> None:
        """Create the read binding table and grant the connector only its policy columns."""
        with self.engine.begin() as connection:
            connection.execute(text(_BINDING_TABLE))
            connection.execute(text(
                "GRANT SELECT (read_principal, tenant, dataset, resource_key, expires_at, revoked_at) "
                "ON public.read_bindings TO trino_reader"
            ))

    def close(self) -> None:
        """Release the network resources this reader created."""
        if self._owns_http:
            self.http.close()
        if self._owns_engine:
            self.engine.dispose()

    def verify_revision(self, bundle: PolicyBundle) -> None:
        """Verify the live Ranger policy, including during publication."""
        with self._revision_lock:
            self._verify_revision(bundle)

    def _require_revision(self, bundle: PolicyBundle) -> None:
        with self._revision_lock:
            version, deadline = self._verified_revisions.get(bundle.tenant, ("", 0.0))
            if version != bundle.version or time.monotonic() >= deadline:
                self._verify_revision(bundle)

    def _verify_revision(self, bundle: PolicyBundle) -> None:
        # An error or revision change must discard the last successful probe.
        self._verified_revisions.pop(bundle.tenant, None)
        schema = _identifier(bundle.tenant)
        principal, token = self._credential(bundle.tenant, "ranger-probe", int(time.time()) + 30)
        result = self._query(
            f"SELECT marker FROM claims.{schema}.warpy_policy_probe",
            principal, token, ["marker"],
        )
        if result.rows != [{"marker": bundle.version}]:
            raise TrinoReadError("Trino has not verified the active Ranger bundle")
        self._verified_revisions[bundle.tenant] = (bundle.version, time.monotonic() + _REVISION_LEASE_SECONDS)

    def read(
        self, request: ReadRequest, decision: ReadDecision, bundle: PolicyBundle,
        before_query: Callable[[], None],
    ) -> TrinoResult:
        """Bind the identity before submission and invalidate it when the read finishes."""
        operation, dataset, record = decision.op, decision.dataset, decision.record
        if not decision.allowed or operation is None or dataset is None or record is None or record.authority is None:
            raise TrinoReadError("a persisted allow is required before a Trino read")
        if operation.tenant != bundle.tenant or operation.policy_version != bundle.version:
            raise TrinoReadError("the read requires a different active policy bundle")
        if record.request_digest != digest(request.model_dump(mode="json")):
            raise TrinoReadError("the request differs from the persisted read decision")
        tenant = operation.tenant
        schema = _identifier(tenant)
        table, key_column = _identifier(dataset.table), _identifier(dataset.key_column)
        fields = list(decision.restrictions["columns"])
        if fields != request.fields or len(set(fields)) != len(fields):
            raise TrinoReadError("the Trino projection differs from the authorized fields")
        columns = ", ".join(_identifier(field) for field in fields)
        # The application submits the one approved key. Ranger applies the independent
        # native row filter and column masks using the signed identity and binding.
        key = request.key.replace("'", "''")
        sql = f"SELECT {columns} FROM claims.{schema}.{table} WHERE {key_column} = '{key}'"
        self._require_revision(bundle)
        expiry = int(min(operation.exp, record.authority.lease_until, time.time() + 30))
        principal, token = self._credential(tenant, operation.purpose, expiry)
        binding = {
            "principal": principal, "tenant": tenant, "dataset": dataset.name, "key": request.key,
            "expiry": datetime.fromtimestamp(expiry, UTC), "grant": operation.grant_id,
            "read_operation": decision.read_operation_id, "parent_operation": operation.operation_id,
            "digest": record.request_digest,
        }
        try:
            with self.engine.begin() as connection:
                connection.execute(text("DELETE FROM public.read_bindings WHERE expires_at <= CURRENT_TIMESTAMP"))
                connection.execute(text(
                    "INSERT INTO public.read_bindings "
                    "(read_principal, tenant, dataset, resource_key, expires_at, grant_id, "
                    "read_operation_id, parent_operation_id, request_digest) VALUES "
                    "(:principal, :tenant, :dataset, :key, :expiry, :grant, "
                    ":read_operation, :parent_operation, :digest)"
                ), binding)
        except SQLAlchemyError as exc:
            raise TrinoReadError("could not create the Trino read binding") from exc
        try:
            result = self._query(sql, principal, token, fields, before_query=before_query)
            self._require_revision(bundle)
            before_query()
            return result
        except TrinoReadError:
            with self._revision_lock:
                self._verified_revisions.pop(tenant, None)
            raise
        finally:
            try:
                with self.engine.begin() as connection:
                    connection.execute(text(
                        "DELETE FROM public.read_bindings WHERE read_principal = :principal"
                    ), {"principal": principal})
            except SQLAlchemyError as exc:
                log.error("could not retire Trino binding for read %s", decision.read_operation_id)
                raise TrinoReadError("could not retire the Trino read binding") from exc

    def revoke(self, grant_ids: list[str]) -> None:
        """Disable bindings from grants revoked while Trino was working."""
        statement = text(
            "UPDATE public.read_bindings SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE grant_id IN :grant_ids AND revoked_at IS NULL"
        ).bindparams(bindparam("grant_ids", expanding=True))
        with self.engine.begin() as connection:
            connection.execute(statement, {"grant_ids": grant_ids})

    def _credential(self, tenant: str, purpose: str, expiry: int) -> tuple[str, str]:
        now = int(time.time())
        if expiry <= now or not _IDENTITY_PART.fullmatch(tenant) or not _IDENTITY_PART.fullmatch(purpose):
            raise TrinoReadError("invalid Trino read identity or expiry")
        identity = f"warpy:{tenant}:{purpose}:{uuid4().hex}"
        token = sign_jwt(
            {"iss": TRINO_ISSUER, "aud": TRINO_ISSUER, "sub": identity, "iat": now, "exp": expiry},
            self.private_key_pem, kid="warpy-trino", typ="JWT",
        )
        return identity, token

    def _query(
        self, sql: str, principal: str, token: str, expected_columns: list[str],
        *, before_query: Callable[[], None] | None = None,
    ) -> TrinoResult:
        headers = {"Authorization": f"Bearer {token}", "X-Trino-User": principal, "X-Trino-Source": "warpy"}
        target = self.url.join("/v1/statement")
        deadline = time.monotonic() + 10
        query_id = None
        columns = None
        rows = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TrinoReadError("Trino did not finish within the read deadline")
            if before_query is not None:
                before_query()
            try:
                if query_id is None:
                    response = self.http.post(target, content=sql, headers=headers, timeout=remaining)
                else:
                    response = self.http.get(target, headers=headers, timeout=remaining)
                response.raise_for_status()
                page = QueryPage.model_validate_json(response.content)
            except httpx.HTTPStatusError as exc:
                raise TrinoReadError(f"Trino request failed (HTTP {exc.response.status_code})") from None
            except (httpx.HTTPError, ValidationError):
                raise TrinoReadError("Trino authorization or transport failed") from None
            if page.error is not None:
                codes = [page.error.get("errorType"), page.error.get("errorName")]
                safe_codes = [code for code in codes if isinstance(code, str) and _ERROR_CODE.fullmatch(code)]
                suffix = f" ({', '.join(safe_codes)})" if safe_codes else ""
                raise TrinoReadError(f"Trino rejected the authorized query{suffix}")
            if not page.id or (query_id is not None and page.id != query_id):
                raise TrinoReadError("Trino did not confirm the authorized query")
            query_id = page.id
            if page.columns is not None:
                columns = [column.name for column in page.columns]
            if (columns is not None and columns != expected_columns) or (page.data and columns is None):
                raise TrinoReadError("Trino returned an unexpected projection")
            if any(len(row) != len(expected_columns) for row in page.data):
                raise TrinoReadError("Trino returned a row with an unexpected shape")
            rows.extend(dict(zip(expected_columns, row, strict=True)) for row in page.data)
            if page.nextUri is None:
                if columns is None:
                    raise TrinoReadError("Trino did not return projection metadata")
                return TrinoResult(query_id, rows)
            target = httpx.URL(page.nextUri)
            if (
                (target.scheme, target.host, target.port) != (self.url.scheme, self.url.host, self.url.port)
                or not target.path.startswith("/v1/statement/")
                or target.username or target.password
            ):
                raise TrinoReadError("Trino returned an invalid query continuation")


def _identifier(value: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise TrinoReadError("the Trino projection uses an invalid identifier")
    return f'"{value}"'
