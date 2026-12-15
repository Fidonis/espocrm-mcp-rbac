"""MCP tool definitions backed by EspoCRM REST calls.

Every tool is an operation of the catalog entry ``espocrm.crm``
(:mod:`mcp_app.operations`): its input schema is the declared one and is checked
before the tool runs. The check chain has already accepted the request
(:mod:`mcp_app.middleware`); each tool then acts in EspoCRM as the identity of
the token, and EspoCRM's own ACL decides. The standard operations
``describe_access`` and ``check_access`` answer with that identity's own rights
(:mod:`mcp_app.access`).

Audit: one ``papaia.audit/1`` row per write, per call under a service account
and per refusal after the chain (EspoCRM refused, unknown user), written right
after EspoCRM answered and before the tool returns.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any, Literal

import anyio
import anyio.to_thread
import httpx
from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request
from papaia_kit.authz import AuditSink, Effect, IdentityKind, Principal

from auth.audit import operation_row
from auth.authz import CATALOG_ID
from auth.refusals import RefusalCache
from config import Settings
from espocrm import api
from espocrm.client import EspoClient, espocrm_client

from . import access
from .errors import ACCESS, INTERNAL, EnvelopeError
from .language import LanguageSync
from .middleware import STATE_PRINCIPAL, STATE_TOKEN
from .operations import OPERATIONS, Operation, declared_tool

logger = logging.getLogger(__name__)

_WRITING = frozenset({Effect.WRITE, Effect.SEND, Effect.DELETE})

Action = Callable[[EspoClient], Awaitable[dict[str, Any]]]


class Runner:
    """Runs one operation as the caller: refusal memory, EspoCRM client, audit row."""

    def __init__(
        self,
        settings: Settings,
        *,
        audit: AuditSink,
        refusals: RefusalCache,
        transport: httpx.AsyncBaseTransport | None = None,
        language: LanguageSync | None = None,
    ) -> None:
        self._settings = settings
        self._audit = audit
        self._refusals = refusals
        self._transport = transport
        self._language = language

    async def run(
        self,
        name: str,
        action: Action,
        *,
        object_ref: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        operation = OPERATIONS[name]
        principal, token = _caller()
        if self._refusals.refused(principal.sub):
            await self._record(operation, principal, "denied", ACCESS, object_ref)
            raise EnvelopeError(ACCESS)
        if self._language is not None:
            # In the background; never delays or fails this call.
            self._language.schedule(principal, token)

        def unknown_user() -> None:
            self._refusals.remember(principal.sub)
            logger.info("EspoCRM did not admit the identity of a token (%s)", name)

        settings = self._settings
        try:
            async with espocrm_client(
                settings.espocrm_url,
                token,
                token_header=settings.espocrm_token_header,
                correlation_id=principal.correlation_id,
                http_timeout=settings.espocrm_http_timeout,
                on_unknown_user=unknown_user,
                transport=self._transport,
            ) as client:
                result = await action(client)
        except EnvelopeError as exc:
            outcome = "denied" if exc.code == ACCESS else "error"
            await self._record(operation, principal, outcome, exc.code, object_ref)
            raise
        except asyncio.CancelledError:
            # Cut off (client gone, shutdown) while EspoCRM may already have acted:
            # the call still owes its row.
            with anyio.CancelScope(shield=True):
                await self._record(operation, principal, "error", INTERNAL, object_ref)
            raise
        except Exception:
            await self._record(operation, principal, "error", INTERNAL, object_ref)
            raise
        created = result.get("id") if operation.effect is Effect.WRITE else None
        if object_ref is None and operation.resource_type and isinstance(created, str):
            object_ref = {"type": operation.resource_type, "id": created}
        await self._record(operation, principal, "allowed", None, object_ref)
        return result

    async def _record(
        self,
        operation: Operation,
        principal: Principal,
        result: str,
        error_code: str | None,
        object_ref: dict[str, str] | None,
    ) -> None:
        if not (
            operation.effect in _WRITING
            or principal.identity_kind is IdentityKind.SERVICE
            or result == "denied"
        ):
            return
        row = operation_row(
            principal,
            writer=self._settings.audit_writer,
            catalog_id=CATALOG_ID,
            operation=operation.name,
            effect=operation.effect.value,
            result=result,
            data_class=operation.data_class_max,
            error_code=error_code,
            object_ref=object_ref,
        )
        # The outbox commits with a synchronous write; kept off the event loop.
        await anyio.to_thread.run_sync(self._audit, row)


def _caller() -> tuple[Principal, str]:
    """The principal the chain verified and the raw token, from the request state."""
    state = get_http_request().state
    principal = getattr(state, STATE_PRINCIPAL, None)
    token = getattr(state, STATE_TOKEN, None)
    if not isinstance(principal, Principal) or not isinstance(token, str) or not token:
        logger.error("Tool invoked without a checked caller in the request state")
        raise EnvelopeError("PK-AUTH-001")
    return principal, token


def register_tools(mcp: FastMCP, runner: Runner, settings: Settings) -> None:
    """Attach all EspoCRM-backed tools to the FastMCP instance."""
    public_url = settings.espocrm_public_url

    # -- read ---------------------------------------------------------------

    async def find_account(q: str, limit: int = 10) -> dict[str, Any]:
        return await runner.run("find_account", lambda c: api.find_account(c, q, limit))

    async def get_account(id: str) -> dict[str, Any]:
        return await runner.run(
            "get_account",
            lambda c: api.get_account(c, id, public_url),
            object_ref={"type": "account", "id": id},
        )

    async def find_contact(q: str, limit: int = 10) -> dict[str, Any]:
        return await runner.run("find_contact", lambda c: api.find_contact(c, q, limit))

    async def list_activities(account_id: str, limit: int = 10) -> dict[str, Any]:
        return await runner.run(
            "list_activities",
            lambda c: api.list_activities(c, account_id, limit),
            object_ref={"type": "account", "id": account_id},
        )

    async def list_opportunities(
        account_id: str | None = None, open_only: bool = True, limit: int = 10
    ) -> dict[str, Any]:
        return await runner.run(
            "list_opportunities",
            lambda c: api.list_opportunities(c, account_id, open_only, limit),
        )

    # -- write --------------------------------------------------------------

    async def add_note(
        parent_type: Literal["Account", "Contact", "Opportunity", "Case"],
        parent_id: str,
        text: str,
    ) -> dict[str, Any]:
        return await runner.run("add_note", lambda c: api.add_note(c, parent_type, parent_id, text))

    async def log_call(
        account_id: str,
        subject: str,
        date_start: str,
        description: str | None = None,
        duration_minutes: int = 15,
        direction: Literal["Inbound", "Outbound"] = "Outbound",
    ) -> dict[str, Any]:
        return await runner.run(
            "log_call",
            lambda c: api.log_call(
                c,
                account_id=account_id,
                subject=subject,
                date_start=date_start,
                duration_minutes=duration_minutes,
                direction=direction,
                description=description,
            ),
        )

    async def create_task(
        parent_type: Literal["Account", "Contact", "Opportunity", "Case"],
        parent_id: str,
        name: str,
        due_date: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        return await runner.run(
            "create_task",
            lambda c: api.create_task(
                c,
                parent_type=parent_type,
                parent_id=parent_id,
                name=name,
                due_date=due_date,
                description=description,
            ),
        )

    # -- standard operations: own rights, no content ------------------------

    async def describe_access() -> dict[str, Any]:
        return await runner.run("describe_access", access.describe_access)

    async def check_access(
        resources: list[dict[str, str]], right: Literal["read", "write", "delete"]
    ) -> dict[str, Any]:
        return await runner.run("check_access", lambda c: access.check_access(c, resources, right))

    tools: list[Callable[..., Any]] = [
        find_account,
        get_account,
        find_contact,
        list_activities,
        list_opportunities,
        add_note,
        log_call,
        create_task,
        describe_access,
        check_access,
    ]
    missing = set(OPERATIONS) - {fn.__name__ for fn in tools}
    if missing:  # pragma: no cover - a declared operation without a tool is a bug
        raise RuntimeError(f"declared operations without a tool: {sorted(missing)}")
    for fn in tools:
        mcp.add_tool(declared_tool(fn))
