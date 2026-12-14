"""Per-request EspoCRM REST client acting as the caller.

Every request carries the caller's token, exactly as the check chain accepted
it, in ``X-Oidc-Token``. EspoCRM's OidcBearer module signs the matching EspoCRM
user in (a person by the OIDC user name, a service account as
``service-account-<client id>``) and EspoCRM's own ACL applies. The client
holds no credentials of its own, follows no redirect (the token never leaves
for another host) and ignores proxy variables. Status codes are mapped to kit
error codes; neither the request nor the answer is ever logged.
"""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Any

import httpx
from papaia_kit.correlation import CORRELATION_HEADER

from mcp_app.errors import ACCESS, INPUT, UPSTREAM, EnvelopeError

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v1"
ID_PATTERN = re.compile(r"[0-9a-f]{17}")
_CONFLICT = "PK-CONFLICT-001"
_RATE = "PK-RATE-001"

QueryParams = Sequence[tuple[str, str | int]]


class UnknownUserError(EnvelopeError):
    """EspoCRM answered 401: it does not admit the identity of the token."""

    def __init__(self) -> None:
        super().__init__(ACCESS)


def checked_id(value: str) -> str:
    """An EspoCRM id, checked again before it becomes part of a path."""
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise EnvelopeError(INPUT, where="id")
    return value


class EspoClient:
    """Thin wrapper over an ``httpx.AsyncClient`` bound to one caller."""

    def __init__(self, http: httpx.AsyncClient, *, on_unknown_user: Callable[[], None]) -> None:
        self._http = http
        self._on_unknown_user = on_unknown_user

    async def get(self, path: str, params: QueryParams | None = None) -> Any:
        return await self._send("GET", path, params=params)

    async def post(self, path: str, body: dict[str, Any]) -> Any:
        return await self._send("POST", path, json=body)

    async def put(self, path: str, body: dict[str, Any]) -> Any:
        return await self._send("PUT", path, json=body)

    async def _send(
        self,
        method: str,
        path: str,
        *,
        params: QueryParams | None = None,
        json: dict[str, Any] | None = None,
    ) -> Any:
        try:
            response = await self._http.request(
                method, API_PREFIX + path, params=list(params or []), json=json
            )
        except httpx.HTTPError as exc:
            logger.warning("EspoCRM not reachable: %s", exc.__class__.__name__)
            raise EnvelopeError(UPSTREAM) from None
        return self._result(response)

    def _result(self, response: httpx.Response) -> Any:
        status = response.status_code
        if status == 401:
            self._on_unknown_user()
            raise UnknownUserError()
        if status in (403, 404):
            raise EnvelopeError(ACCESS)
        if status == 400:
            raise EnvelopeError(INPUT)
        if status == 409:
            raise EnvelopeError(_CONFLICT)
        if status == 429:
            raise EnvelopeError(_RATE)
        if status >= 300:
            logger.warning("EspoCRM answered status %d", status)
            raise EnvelopeError(UPSTREAM)
        try:
            return response.json()
        except ValueError:
            logger.warning("EspoCRM answered status %d without JSON", status)
            raise EnvelopeError(UPSTREAM) from None


@asynccontextmanager
async def espocrm_client(
    base_url: str,
    token: str,
    *,
    token_header: str,
    correlation_id: str,
    http_timeout: float,
    on_unknown_user: Callable[[], None],
    transport: httpx.AsyncBaseTransport | None = None,
) -> AsyncIterator[EspoClient]:
    """Yield a short-lived client that acts as the holder of ``token``."""
    headers = {
        token_header: token,
        CORRELATION_HEADER: correlation_id,
        "Accept": "application/json",
    }
    http = httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        timeout=http_timeout,
        follow_redirects=False,
        trust_env=False,
        transport=transport,
    )
    try:
        yield EspoClient(http, on_unknown_user=on_unknown_user)
    finally:
        try:
            await http.aclose()
        except Exception:
            logger.exception("Failed to close the EspoCRM client cleanly")
