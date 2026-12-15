"""The person's open CRM tasks for "Meine Aufgaben" (papaia-kit contract/tasks.md).

The kit's collector (``papaia_kit.tasks.collect``) reads two routes of every task
source with a token exchanged for the person and this server's audience:

- ``GET /api/v1/me/tasks``: the open EspoCRM tasks assigned to the calling person, as
  ``{"format": "papaia.task-item/1", "tasks": [...]}``, at most 2000.
- ``GET /api/v1/me/tasks/summary``: ``{"open", "overdue", "revision"}`` for the same
  tasks; ``revision`` changes whenever the list changes.

Open means status neither Completed nor Canceled (Not Started, Started, Deferred).
Assigned means EspoCRM's filter "only my" for the signed-in person: the assigned user,
or one of the assigned users where the entity has several. Calls and meetings are not
tasks and stay out. EspoCRM is read with the person's own token in ``X-Oidc-Token``,
as the tools and the personal area do, so EspoCRM's rights decide every record.

Who may call: the same check chain as a tool call, for a person with a module role
and the effect ``read`` (service accounts are refused), and on top of it only the
clients named in ``TASK_CLIENTS`` (default ``papaia-me``). A task client other than
``papaia-me`` may read no other route of the audience: the tool route and the personal
area answer it 403 (:func:`mcp_refusal`). ``papaia-me`` keeps the personal area and
the one tool it needs, ``describe_access``.

An item carries the task's name as title, its due date, its creation time, the name
of its parent record and the task id, nothing else. EspoCRM opens a record only by a
fragment (``/#Task/view/<id>``), which an item's ``href`` cannot carry: ``href`` is the
CRM's start page and ``ref.task_id`` names the task.

Every request writes one audit row; the chain writes the row of a request it refuses.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime
from typing import Any

import anyio.to_thread
import httpx
from papaia_kit.authz import (
    CORRELATION_HEADER,
    ORIGIN_HEADER,
    AuditSink,
    AuthzDenied,
    Principal,
    bearer_token,
)
from papaia_kit.correlation import is_valid_correlation_id
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from auth.audit import operation_row
from auth.authz import CATALOG_ID, ServerAuthz
from auth.refusals import RefusalCache
from config import Settings
from espocrm.client import EspoClient, QueryParams, espocrm_client

from .errors import ACCESS, INTERNAL, EnvelopeError
from .operations import OPERATIONS
from .personal import _NO_STORE, ME_CLIENT, PROBLEM, RefusedError, _problem

logger = logging.getLogger(__name__)

FORMAT = "papaia.task-item/1"
SOURCE = "espocrm"
KIND = "crm_task"

TASKS_PATH = "/api/v1/me/tasks"
SUMMARY_PATH = "/api/v1/me/tasks/summary"
# Operation names in the chain's and the audit rows' terms; the add-on manifest
# declares the same names for the two routes.
ROUTES = {TASKS_PATH: "list_tasks", SUMMARY_PATH: "list_tasks_summary"}
# The one tool Mein Bereich calls (its connections page).
ME_TOOLS = frozenset({"describe_access"})

CLOSED_STATUSES = ("Completed", "Canceled")
SELECT = "id,name,status,dateEnd,dateEndDate,createdAt,modifiedAt,parentType,parentName"
MAX_TASKS = 2000
PAGE = 200
# The collector waits 5 s for a source; both routes answer within 4 s or not at all.
DEADLINE = 4.0
REQUEST_TIMEOUT = 3.5
TITLE_MAX = 200
UNTITLED = {"de": "Aufgabe ohne Titel", "en": "Untitled task"}
# The CRM's start page: EspoCRM routes records in the URL fragment, which an href
# cannot carry (task-item.v1 ``href``).
HREF = "/"

_RECORD_ID = re.compile(r"[0-9a-f]{17}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_SPACE = re.compile(r"\s+")


# ---------------------------------------------------------------------------
# Who may call
# ---------------------------------------------------------------------------


def mcp_refusal(azp: str, operation: str, task_clients: Iterable[str]) -> bool:
    """Whether the tool route refuses a request the chain allowed (contract/tasks.md).

    A client admitted to the task routes may read no other route of the audience:
    a task client other than ``papaia-me`` is refused every message, ``papaia-me``
    every tool but ``describe_access`` (session messages such as ``initialize``
    stay open to it).
    """
    if azp == ME_CLIENT:
        return operation in OPERATIONS and operation not in ME_TOOLS
    return azp in frozenset(task_clients)


# ---------------------------------------------------------------------------
# EspoCRM reads and the item mapping
# ---------------------------------------------------------------------------


def open_tasks_query(offset: int, size: int) -> QueryParams:
    """EspoCRM's list query: the person's open tasks, one page."""
    query: list[tuple[str, str | int]] = [
        ("boolFilterList[]", "onlyMy"),
        ("where[0][type]", "notIn"),
        ("where[0][attribute]", "status"),
    ]
    query += [("where[0][value][]", status) for status in CLOSED_STATUSES]
    query += [
        ("select", SELECT),
        ("orderBy", "createdAt"),
        ("order", "asc"),
        ("maxSize", size),
        ("offset", offset),
    ]
    return query


async def open_tasks(client: EspoClient) -> tuple[list[dict[str, Any]], int]:
    """The person's open tasks (at most ``MAX_TASKS``) and how many there are."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    total: int | None = None
    offset = 0
    while len(rows) < MAX_TASKS:
        answer = await client.get("/Task", open_tasks_query(offset, PAGE))
        page = answer.get("list") if isinstance(answer, dict) else None
        page = [r for r in page if isinstance(r, dict)] if isinstance(page, list) else []
        if total is None:
            counted = answer.get("total") if isinstance(answer, dict) else None
            if isinstance(counted, int) and not isinstance(counted, bool) and counted >= 0:
                total = counted
        for row in page:
            task_id = row.get("id")
            if isinstance(task_id, str) and _RECORD_ID.fullmatch(task_id) and task_id not in seen:
                seen.add(task_id)
                rows.append(row)
        offset += len(page)
        if len(page) < PAGE or (total is not None and offset >= total):
            break
    rows = rows[:MAX_TASKS]
    return rows, max(total or 0, len(rows))


def _line(value: Any) -> str | None:
    """One line of plain text, at most ``TITLE_MAX`` characters; None when empty."""
    if not isinstance(value, str):
        return None
    text = _SPACE.sub(" ", _CONTROL.sub(" ", value)).strip()
    return text[:TITLE_MAX].rstrip() or None


def _instant(value: Any) -> datetime | None:
    """EspoCRM's ``2026-11-29 12:34:56`` (UTC) as an aware datetime."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return None


def _day(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _rfc3339(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def due(row: dict[str, Any], now: datetime) -> tuple[str | None, bool]:
    """``(due_at, overdue)`` of one task.

    An all-day task (``dateEndDate``) is due on that day: ``due_at`` is its start in
    UTC, and it is overdue from the next day on. A task with a time (``dateEnd``) is
    overdue once that instant has passed.
    """
    day = _day(row.get("dateEndDate"))
    if day is not None:
        start = datetime(day.year, day.month, day.day, tzinfo=UTC)
        return _rfc3339(start), day < now.date()
    moment = _instant(row.get("dateEnd"))
    if moment is not None:
        return _rfc3339(moment), moment < now
    return None, False


def task_item(row: dict[str, Any], now: datetime) -> dict[str, Any]:
    """One ``papaia.task-item/1`` item: names, dates and ids, no content."""
    task_id = str(row["id"])
    name = _line(row.get("name"))
    created = _instant(row.get("createdAt"))
    due_at, _overdue = due(row, now)
    return {
        "format": FORMAT,
        "id": f"{SOURCE}:task:{task_id}",
        "source": SOURCE,
        "kind": KIND,
        "title": {"de": name, "en": name} if name else dict(UNTITLED),
        "href": HREF,
        "due_at": due_at,
        "created_at": _rfc3339(created) if created else None,
        "subject": _line(row.get("parentName")),
        "ref": {"task_id": task_id},
    }


def revision(rows: list[dict[str, Any]], total: int) -> str:
    """Changes whenever the list changes: over the fields an item is built from."""
    fields = ("id", "modifiedAt", "status", "dateEnd", "dateEndDate", "name", "parentName")
    state = sorted(
        [str(row.get(key)) if row.get(key) is not None else "" for key in fields] for row in rows
    )
    digest = hashlib.sha256(json.dumps([total, state], ensure_ascii=False).encode("utf-8"))
    return digest.hexdigest()[:32]


def task_list(rows: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    return {"format": FORMAT, "tasks": [task_item(row, now) for row in rows]}


def task_summary(rows: list[dict[str, Any]], total: int, now: datetime) -> dict[str, Any]:
    overdue = sum(1 for row in rows if due(row, now)[1])
    return {"open": total, "overdue": min(overdue, total), "revision": revision(rows, total)}


# ---------------------------------------------------------------------------
# The ASGI app
# ---------------------------------------------------------------------------


class TaskRoutes:
    """The two task routes behind the check chain; one audit row per request."""

    def __init__(
        self,
        settings: Settings,
        *,
        authz: ServerAuthz,
        audit: AuditSink,
        refusals: RefusalCache,
        transport: httpx.AsyncBaseTransport | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._settings = settings
        self._authz = authz
        self._audit = audit
        self._refusals = refusals
        self._transport = transport
        self._now = now
        self._clients = settings.task_client_set

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = await self.answer(Request(scope, receive))
        await response(scope, receive, send)

    async def answer(self, request: Request) -> Response:
        operation = ROUTES.get(request.url.path)
        if operation is None:
            return _problem(404, "unknown_operation")
        if request.method != "GET":
            return _problem(405, "not_allowed_now")
        header_cid = request.headers.get(CORRELATION_HEADER)
        token = bearer_token(request.headers.get("authorization")) or ""
        try:
            # The chain may fetch the realm keys (blocking, short timeout).
            principal = await anyio.to_thread.run_sync(
                lambda: self._authz.check_person(
                    token,
                    operation=operation,
                    correlation_id=header_cid if is_valid_correlation_id(header_cid) else None,
                    origin_header=request.headers.get(ORIGIN_HEADER),
                )
            )
        except AuthzDenied as denied:
            # The chain has written the row; the caller sees the class only.
            logger.info("Task route refused: %s (%s)", denied.reason.value, operation)
            return JSONResponse(
                denied.envelope.to_dict(),
                status_code=denied.status,
                headers=_NO_STORE,
                media_type=PROBLEM,
            )
        data_class = "personal" if operation == ROUTES[TASKS_PATH] else "internal"
        try:
            body = await asyncio.wait_for(self._run(operation, principal, token), DEADLINE)
        except RefusedError as refused:
            await self._record(principal, operation, "denied", refused.audit_code, data_class)
            return _problem(refused.status, refused.code, **refused.extra)
        except TimeoutError:
            logger.info("Task route: EspoCRM did not answer in time (%s)", operation)
            await self._record(principal, operation, "error", "PK-UPSTREAM-001", data_class)
            return _problem(502, "unreachable")
        except EnvelopeError as exc:
            if exc.code == ACCESS:
                await self._record(principal, operation, "denied", ACCESS, data_class)
                return _problem(403, "forbidden")
            await self._record(principal, operation, "error", exc.code, data_class)
            return _problem(502, "unreachable")
        except Exception as exc:
            logger.error("Task route failed: %s (%s)", exc.__class__.__name__, operation)
            await self._record(principal, operation, "error", INTERNAL, data_class)
            return _problem(500, "internal_error")
        await self._record(principal, operation, "allowed", None, data_class)
        return JSONResponse(body, headers=_NO_STORE)

    async def _run(self, operation: str, principal: Principal, token: str) -> dict[str, Any]:
        if principal.azp not in self._clients:
            raise RefusedError(403, "forbidden", ACCESS)
        if self._refusals.refused(principal.sub):
            raise RefusedError(403, "forbidden", ACCESS)

        def unknown_user() -> None:
            self._refusals.remember(principal.sub)
            logger.info("EspoCRM did not admit the identity of a token (%s)", operation)

        async with espocrm_client(
            self._settings.espocrm_url,
            token,
            token_header=self._settings.espocrm_token_header,
            correlation_id=principal.correlation_id,
            http_timeout=min(REQUEST_TIMEOUT, self._settings.espocrm_http_timeout),
            on_unknown_user=unknown_user,
            transport=self._transport,
        ) as client:
            rows, total = await open_tasks(client)
        now = self._now()
        if operation == ROUTES[TASKS_PATH]:
            return task_list(rows, now)
        return task_summary(rows, total, now)

    async def _record(
        self,
        principal: Principal,
        operation: str,
        result: str,
        error_code: str | None,
        data_class: str,
    ) -> None:
        row = operation_row(
            principal,
            writer=self._settings.audit_writer,
            catalog_id=CATALOG_ID,
            operation=operation,
            effect="read",
            result=result,
            data_class=data_class,
            error_code=error_code,
        )
        # The outbox commits with a synchronous write; kept off the event loop.
        await anyio.to_thread.run_sync(self._audit, row)


class TaskRoutesMiddleware:
    """Hands the two task routes to :class:`TaskRoutes`, everything else on.

    Outside the MCP check middleware: the task routes are plain REST reads with a
    check of their own, never JSON-RPC.
    """

    def __init__(self, app: ASGIApp, *, tasks: TaskRoutes) -> None:
        self.app = app
        self._tasks = tasks

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path", "") in ROUTES:
            await self._tasks(scope, receive, send)
            return
        await self.app(scope, receive, send)
