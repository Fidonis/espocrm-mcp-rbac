"""ASGI middleware: run the kit check chain for every MCP request.

A low-level ASGI middleware (instead of Starlette's ``BaseHTTPMiddleware``)
because the streamable-HTTP transport sends streaming responses, which
``BaseHTTPMiddleware`` would buffer.

The chain needs the operation and its effect, so the JSON-RPC message is read
first (at most ``MCP_MAX_BODY_BYTES``): a ``tools/call`` of a declared tool is
checked as that operation with its declared effect; every other message
(``initialize``, ``tools/list``, notifications, a call of an undeclared tool)
as a read named after its method. The body is then handed on unchanged.

A client admitted to the task routes of "Meine Aufgaben" may read no other route
of the audience (papaia-kit contract/tasks.md): after the chain, such a request is
refused with 403 and an audit row (``tasks.mcp_refusal``).

The person is taken from the verified token only. The raw token is kept in the
request state for exactly one purpose: it is passed on, unchanged, to EspoCRM
in ``X-Oidc-Token``. It is never logged.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import anyio.to_thread
from papaia_kit.authz import (
    CORRELATION_HEADER,
    ORIGIN_HEADER,
    AuditSink,
    AuthzDenied,
    Effect,
    bearer_token,
)
from papaia_kit.correlation import MCP_META_KEY, is_valid_correlation_id
from papaia_kit.errors import CONTENT_TYPE, build_envelope, normalize_correlation_id
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from auth.audit import operation_row
from auth.authz import CATALOG_ID, ServerAuthz

from .errors import ACCESS, INPUT, INTERNAL, STATE_CORRELATION_ID
from .operations import OPERATIONS
from .tasks import mcp_refusal

logger = logging.getLogger(__name__)

# Scope-state keys; tools read them via ``get_http_request().state``.
STATE_PRINCIPAL = "principal"
STATE_TOKEN = "bearer_token"

_PUBLIC_PATHS = frozenset({"/health", "/healthz"})
# Operation names the chain accepts; any other method name is recorded as "unknown".
_OPERATION_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
SESSION_OPERATION = "mcp_session"


class _BodyTooLargeError(Exception):
    pass


def operation_of(message: Any) -> tuple[str, Effect, str | None]:
    """``(operation, effect, correlation id from _meta)`` of one JSON-RPC message."""
    if not isinstance(message, dict):
        return SESSION_OPERATION, Effect.READ, None
    method = message.get("method")
    params = message.get("params")
    params = params if isinstance(params, dict) else {}
    meta = params.get("_meta")
    value = meta.get(MCP_META_KEY) if isinstance(meta, dict) else None
    meta_id = value if is_valid_correlation_id(value) else None
    if method == "tools/call":
        name = params.get("name")
        operation = OPERATIONS.get(name) if isinstance(name, str) else None
        if operation is not None:
            return operation.name, operation.effect, meta_id
    if not isinstance(method, str):
        return SESSION_OPERATION, Effect.READ, meta_id
    name = method.replace("/", "_")
    return (name if _OPERATION_NAME.fullmatch(name) else "unknown"), Effect.READ, meta_id


class AuthzMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        authz: ServerAuthz,
        max_body_bytes: int,
        task_clients: frozenset[str] = frozenset(),
        audit: AuditSink | None = None,
        writer: str = "",
    ) -> None:
        self.app = app
        self._authz = authz
        self._max_body = max_body_bytes
        self._task_clients = task_clients
        self._audit = audit
        self._writer = writer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path", "") in _PUBLIC_PATHS:
            await self.app(scope, receive, send)
            return

        header_cid = _get_header(scope, CORRELATION_HEADER.lower().encode("latin-1"))
        origin_header = _get_header(scope, ORIGIN_HEADER.lower().encode("latin-1"))
        token = bearer_token(_get_header(scope, b"authorization")) or ""

        body = b""
        message: Any = None
        if scope.get("method") == "POST":
            try:
                body = await _read_body(receive, self._max_body)
            except _BodyTooLargeError:
                envelope = build_envelope(
                    INPUT, correlation_id=normalize_correlation_id(header_cid), lang="en"
                )
                await _respond(send, envelope.status, envelope.to_dict())
                return
            try:
                message = json.loads(body) if body else None
            except (UnicodeDecodeError, ValueError, RecursionError):
                message = None
        operation, effect, meta_cid = operation_of(message)
        correlation_id = header_cid if is_valid_correlation_id(header_cid) else meta_cid

        try:
            # The chain may fetch the realm keys (blocking, short timeout).
            principal = await anyio.to_thread.run_sync(
                lambda: self._authz.check(
                    token,
                    operation=operation,
                    effect=effect,
                    correlation_id=correlation_id,
                    origin_header=origin_header,
                )
            )
        except AuthzDenied as denied:
            # The reason stays in the log; the caller only sees the class.
            logger.info("Request refused: %s (%s)", denied.reason.value, operation)
            await _respond(send, denied.status, denied.envelope.to_dict())
            return
        except Exception as exc:
            logger.error("Unexpected error in the check chain: %s", exc.__class__.__name__)
            envelope = build_envelope(
                INTERNAL, correlation_id=normalize_correlation_id(correlation_id), lang="en"
            )
            await _respond(send, envelope.status, envelope.to_dict())
            return

        if mcp_refusal(principal.azp, operation, self._task_clients):
            logger.info("Request refused: task client on the tool route (%s)", operation)
            if self._audit is not None:
                row = operation_row(
                    principal,
                    writer=self._writer,
                    catalog_id=CATALOG_ID,
                    operation=operation,
                    effect=effect.value,
                    result="denied",
                    error_code=ACCESS,
                )
                # The outbox commits with a synchronous write; kept off the event loop.
                await anyio.to_thread.run_sync(self._audit, row)
            # 403 as the chain answers a refused client (contract/tasks.md).
            envelope = build_envelope(
                ACCESS, correlation_id=principal.correlation_id, lang="en", status=403
            )
            await _respond(send, envelope.status, envelope.to_dict())
            return

        state = scope.setdefault("state", {})
        state[STATE_PRINCIPAL] = principal
        state[STATE_TOKEN] = token
        state[STATE_CORRELATION_ID] = principal.correlation_id
        downstream = _replay(body, receive) if scope.get("method") == "POST" else receive
        await self.app(scope, downstream, send)


async def _read_body(receive: Receive, limit: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            raise _BodyTooLargeError()
        chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


def _get_header(scope: Scope, name: bytes) -> str | None:
    for raw_name, raw_value in scope.get("headers", []):
        if raw_name.lower() == name:
            value: bytes = raw_value
            return value.decode("latin-1")
    return None


async def _respond(send: Send, status: int, body: dict[str, Any]) -> None:
    payload = json.dumps(body).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", CONTENT_TYPE.encode("ascii")),
        (b"content-length", str(len(payload)).encode("ascii")),
    ]
    if status == 401:
        headers.append((b"www-authenticate", b'Bearer realm="mcp", error="invalid_token"'))
    start: Message = {"type": "http.response.start", "status": status, "headers": headers}
    await send(start)
    body_msg: Message = {"type": "http.response.body", "body": payload}
    await send(body_msg)
