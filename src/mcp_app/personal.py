"""The personal area of the CRM in Mein Bereich (personal-area contract version 1).

Mein Bereich (the platform's ``me-web``) shows what a module keeps about the signed-in
person. For the CRM it calls this server on its own TLS port:

- ``GET /api/v1/me/settings``: the module's settings groups; the CRM has none.
- ``GET /api/v1/me/data/summary``: per category the number of records the person is
  assigned to or created (accounts, contacts, opportunities, calls, tasks) and the
  posts the person wrote (notes). Counts only, never content; answered within 1.8 s,
  because Mein Bereich waits 2 s.
- ``GET /api/v1/me/data/export``: those records as one JSON object
  (``espocrm.me-export/1``), built on every call and never stored; it needs a sign-in
  at most 300 s old (``403 step_up_required`` with ``max_age`` otherwise).

Erasure is by request: the CRM keeps business records, so Mein Bereich routes a request
to the installation's data protection contact; there is no deletion route here.

Every request passes the same check chain as a tool call (:class:`auth.authz.ServerAuthz`):
signature, issuer, type, the audience ``mcp-espocrm``, the calling client in the azp
allow list with the effect ``read``, a person (service accounts are refused), the
revocation list and a module role. On top of the chain only the client ``papaia-me`` is
admitted. EspoCRM is then read with the same token in ``X-Oidc-Token``, exactly as the
tools do, so EspoCRM's own rights decide what is counted and exported. Each note is read
once more by id, because EspoCRM's note list does not apply the access rules of the
note's parent record.

Audit: the chain writes the row of a request it refuses; every other request writes one
``papaia.audit/1`` row here, with the result.

Transport: TLS with the server certificate the platform PKI issues for the service
(``<config>/pki/<add-on>/espocrm-mcp/``: ``tls.crt``, ``tls.key``, ``generation``),
mounted read-only into ``ME_TLS_DIR``. A changed ``generation`` loads the renewed
certificate for new connections without a restart.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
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
from starlette.types import Receive, Scope, Send

from auth.audit import operation_row
from auth.authz import CATALOG_ID, ServerAuthz
from auth.refusals import RefusalCache
from config import Settings
from espocrm.client import EspoClient, UnknownUserError, espocrm_client

from .errors import ACCESS, INTERNAL, UPSTREAM, EnvelopeError
from .language import LanguageSync

logger = logging.getLogger(__name__)

CONTRACT = 1
MODULE = "espocrm"
ME_CLIENT = "papaia-me"
EXPORT_FORMAT = "espocrm.me-export/1"

SETTINGS_PATH = "/api/v1/me/settings"
SUMMARY_PATH = "/api/v1/me/data/summary"
EXPORT_PATH = "/api/v1/me/data/export"
# Operation names in the chain's and the audit rows' terms.
ROUTES = {
    SETTINGS_PATH: "me_settings",
    SUMMARY_PATH: "me_data_summary",
    EXPORT_PATH: "me_data_export",
}

STEP_UP_MAX_AGE = 300
CLOCK_LEEWAY = 30
# Mein Bereich waits 2 s for a module and 10 s for an export.
SUMMARY_DEADLINE = 1.8
# Longer than the deadline: the deadline leaves a slow category out. A shorter limit
# would end the read as "EspoCRM unreachable" and answer 502 for the whole summary.
SUMMARY_REQUEST_TIMEOUT = 2.5
EXPORT_DEADLINE = 8.0
EXPORT_REQUEST_TIMEOUT = 5.0
PAGE = 200
EXPORT_LIMIT = 1000
NOTE_LIMIT = 200
MAX_EXPORT_BYTES = 8 * 1024 * 1024

_RECORD_ID = re.compile(r"[0-9a-f]{17}")
_NO_STORE = {"Cache-Control": "no-store"}
PROBLEM = "application/problem+json"


@dataclass(frozen=True)
class Category:
    """One kind of CRM record in the summary and the export."""

    id: str
    entity: str
    title: dict[str, str]
    purpose: dict[str, str]
    select: tuple[str, ...]
    # Assigned to or created by the person; False: created by the person only.
    assigned: bool = True
    extra: tuple[tuple[str, str], ...] = ()


_COMMON = ("id", "createdAt", "modifiedAt", "createdById")
_ASSIGNED = (*_COMMON, "assignedUserId")
_PARENT = ("parentType", "parentId", "parentName")

CATEGORIES: tuple[Category, ...] = (
    Category(
        "accounts",
        "Account",
        {"de": "Firmen", "en": "Accounts"},
        {
            "de": "Firmen, die Ihnen zugewiesen sind oder die Sie angelegt haben.",
            "en": "Accounts assigned to you or created by you.",
        },
        (
            *_ASSIGNED,
            "name",
            "type",
            "industry",
            "website",
            "emailAddress",
            "phoneNumber",
            "billingAddressCity",
            "billingAddressCountry",
            "description",
        ),
    ),
    Category(
        "contacts",
        "Contact",
        {"de": "Kontakte", "en": "Contacts"},
        {
            "de": "Kontaktpersonen, die Ihnen zugewiesen sind oder die Sie angelegt haben.",
            "en": "Contacts assigned to you or created by you.",
        },
        (
            *_ASSIGNED,
            "name",
            "title",
            "accountId",
            "accountName",
            "emailAddress",
            "phoneNumber",
            "addressCity",
            "addressCountry",
            "description",
        ),
    ),
    Category(
        "opportunities",
        "Opportunity",
        {"de": "Verkaufschancen", "en": "Opportunities"},
        {
            "de": "Verkaufschancen, die Ihnen zugewiesen sind oder die Sie angelegt haben.",
            "en": "Opportunities assigned to you or created by you.",
        },
        (
            *_ASSIGNED,
            "name",
            "stage",
            "amount",
            "amountCurrency",
            "probability",
            "closeDate",
            "accountId",
            "accountName",
            "description",
        ),
    ),
    Category(
        "notes",
        "Note",
        {"de": "Notizen", "en": "Notes"},
        {
            "de": "Notizen, die Sie im Verlauf von Datensätzen geschrieben haben.",
            "en": "Notes you wrote in the stream of records.",
        },
        (*_COMMON, "type", "post", *_PARENT),
        assigned=False,
        extra=(("type", "Post"),),
    ),
    Category(
        "calls",
        "Call",
        {"de": "Anrufe", "en": "Calls"},
        {
            "de": "Anrufe, die Ihnen zugewiesen sind oder die Sie erfasst haben.",
            "en": "Calls assigned to you or logged by you.",
        },
        (
            *_ASSIGNED,
            "name",
            "status",
            "direction",
            "dateStart",
            "dateEnd",
            "description",
            *_PARENT,
        ),
    ),
    Category(
        "tasks",
        "Task",
        {"de": "Aufgaben", "en": "Tasks"},
        {
            "de": "Aufgaben, die Ihnen zugewiesen sind oder die Sie angelegt haben.",
            "en": "Tasks assigned to you or created by you.",
        },
        (
            *_ASSIGNED,
            "name",
            "status",
            "priority",
            "dateStart",
            "dateEnd",
            "dateCompleted",
            "description",
            *_PARENT,
        ),
    ),
)
# CRM records name people (contacts, the person's own activity): personal data.
DATA_CLASS = "personal"
RETENTION = {
    "de": "Nach der Aufbewahrungsregel des Betreibers (Handels- und Steuerrecht).",
    "en": "Under the operator's retention rule (commercial and tax law).",
}


class RefusedError(Exception):
    """An answer other than 200, decided after the chain."""

    def __init__(self, status: int, code: str, audit_code: str, **extra: Any) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.audit_code = audit_code
        self.extra = extra


# ---------------------------------------------------------------------------
# EspoCRM reads
# ---------------------------------------------------------------------------


def owner_filter(category: Category, uid: str) -> list[tuple[str, str | int]]:
    """EspoCRM's ``where`` for the person's records of one category."""
    query: list[tuple[str, str | int]]
    if category.assigned:
        query = [("where[0][type]", "or")]
        for index, attribute in enumerate(("assignedUserId", "createdById")):
            query += [
                (f"where[0][value][{index}][type]", "equals"),
                (f"where[0][value][{index}][attribute]", attribute),
                (f"where[0][value][{index}][value]", uid),
            ]
    else:
        query = [
            ("where[0][type]", "equals"),
            ("where[0][attribute]", "createdById"),
            ("where[0][value]", uid),
        ]
    for offset, (attribute, value) in enumerate(category.extra, start=1):
        query += [
            (f"where[{offset}][type]", "equals"),
            (f"where[{offset}][attribute]", attribute),
            (f"where[{offset}][value]", value),
        ]
    return query


def _total(answer: Any) -> int | None:
    """EspoCRM's count; None when it did not count (-1, -2: ``countDisabled``)."""
    total = answer.get("total") if isinstance(answer, dict) else None
    if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
        return total
    return None


def _rows(answer: Any) -> list[dict[str, Any]]:
    rows = answer.get("list") if isinstance(answer, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _clean(category: Category, row: dict[str, Any]) -> dict[str, Any]:
    """Only the selected attributes, in the order of the selection."""
    return {key: row.get(key) for key in category.select}


def _no_access(exc: EnvelopeError) -> bool:
    """EspoCRM does not let the person read this kind (403/404), not an unknown user."""
    return exc.code == ACCESS and not isinstance(exc, UnknownUserError)


async def _user(client: EspoClient) -> tuple[str, Any]:
    answer = await client.get("/App/user")
    user = answer.get("user") if isinstance(answer, dict) else None
    uid = user.get("id") if isinstance(user, dict) else None
    if not isinstance(uid, str) or not _RECORD_ID.fullmatch(uid):
        raise EnvelopeError(UPSTREAM)
    return uid, user.get("userName") if isinstance(user, dict) else None


async def summary(
    client: EspoClient, clock: Callable[[], float] = time.monotonic
) -> dict[str, Any]:
    deadline = clock() + SUMMARY_DEADLINE
    try:
        uid, _name = await _within(deadline, clock, _user(client))
    except TimeoutError:
        raise EnvelopeError(UPSTREAM) from None

    async def count(category: Category) -> int | None:
        base = owner_filter(category, uid)
        try:
            found = _total(
                await client.get(
                    "/" + category.entity, [*base, ("maxSize", 1), ("offset", 0), ("select", "id")]
                )
            )
            if found is not None:
                return found
            # Counting switched off for this kind: one page of ids tells an exact
            # number below PAGE.
            rows = _rows(
                await client.get(
                    "/" + category.entity,
                    [*base, ("maxSize", PAGE), ("offset", 0), ("select", "id")],
                )
            )
        except EnvelopeError as exc:
            if _no_access(exc):
                logger.info("Personal area: category %s left out (no access)", category.id)
                return None
            raise
        if len(rows) < PAGE:
            return len(rows)
        logger.info("Personal area: category %s left out (count unknown)", category.id)
        return None

    tasks = [asyncio.create_task(count(category)) for category in CATEGORIES]
    _done, pending = await asyncio.wait(tasks, timeout=max(0.0, deadline - clock()))
    for task in pending:
        task.cancel()
    # Collected, so no exception of a task goes unretrieved; the results are read below.
    await asyncio.gather(*tasks, return_exceptions=True)
    categories = []
    for category, task in zip(CATEGORIES, tasks, strict=True):
        if task in pending:
            logger.info("Personal area: category %s left out (too slow)", category.id)
            continue
        # An unknown user or an unreachable EspoCRM answers for the whole summary.
        found = task.result()
        if found is None:
            continue
        categories.append(
            {
                "id": category.id,
                "title": category.title,
                "count": found,
                "data_class": DATA_CLASS,
                "purpose": category.purpose,
                "retention": RETENTION,
            }
        )
    return {"contract": CONTRACT, "module": MODULE, "categories": categories}


async def export(
    client: EspoClient,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    deadline = clock() + EXPORT_DEADLINE
    uid, user_name = await _user(client)
    size = 0
    sections: dict[str, dict[str, Any]] = {}
    for category in CATEGORIES:
        section: dict[str, Any] = {"title": category.title, "access": True, "truncated": False}
        try:
            records, total, truncated = await _records(client, category, uid, deadline, clock)
        except EnvelopeError as exc:
            if not _no_access(exc):
                raise
            section.update(access=False, count=0, records=[])
            sections[category.id] = section
            continue
        kept = []
        for record in records:
            size += len(json.dumps(record, ensure_ascii=False))
            if size > MAX_EXPORT_BYTES:
                truncated = True
                break
            kept.append(record)
        section.update(
            count=total if total is not None else len(kept),
            records=kept,
            truncated=truncated or (total is not None and total > len(kept)),
        )
        sections[category.id] = section
    return {
        "format": EXPORT_FORMAT,
        "contract": CONTRACT,
        "module": MODULE,
        "generated_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": {"id": uid, "user_name": user_name if isinstance(user_name, str) else None},
        "categories": sections,
    }


async def _within(deadline: float, clock: Callable[[], float], call: Any) -> Any:
    """One EspoCRM read, cut off at the export's deadline."""
    return await asyncio.wait_for(call, timeout=max(0.05, deadline - clock()))


async def _records(
    client: EspoClient,
    category: Category,
    uid: str,
    deadline: float,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], int | None, bool]:
    limit = NOTE_LIMIT if category.entity == "Note" else EXPORT_LIMIT
    rows: list[dict[str, Any]] = []
    total: int | None = None
    truncated = False
    offset = 0
    while len(rows) < limit:
        if clock() >= deadline:
            truncated = True
            break
        query = [
            *owner_filter(category, uid),
            ("maxSize", min(PAGE, limit - len(rows))),
            ("offset", offset),
            ("select", ",".join(category.select)),
            ("orderBy", "createdAt"),
            ("order", "asc"),
        ]
        try:
            answer = await _within(deadline, clock, client.get("/" + category.entity, query))
        except TimeoutError:
            truncated = True
            break
        total = _total(answer) if total is None else total
        page = _rows(answer)
        rows += page
        offset += len(page)
        if not page or (total is not None and offset >= total):
            break
    if category.entity == "Note":
        rows, dropped, late = await _readable_notes(client, rows, deadline, clock)
        truncated = truncated or late
        if total is not None:
            total = max(0, total - dropped)
    return [_clean(category, r) for r in rows], total, truncated


async def _readable_notes(
    client: EspoClient,
    rows: list[dict[str, Any]],
    deadline: float,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], int, bool]:
    """Each note once more by id: EspoCRM's note list does not apply the access of the
    note's parent record, its read by id does."""
    kept: list[dict[str, Any]] = []
    dropped = 0
    for row in rows:
        note_id = row.get("id")
        if not isinstance(note_id, str) or not _RECORD_ID.fullmatch(note_id):
            dropped += 1
            continue
        if clock() >= deadline:
            return kept, dropped, True
        try:
            await _within(deadline, clock, client.get("/Note/" + note_id, [("select", "id")]))
        except TimeoutError:
            return kept, dropped, True
        except EnvelopeError as exc:
            if not _no_access(exc):
                raise
            dropped += 1
            continue
        kept.append(row)
    return kept, dropped, False


# ---------------------------------------------------------------------------
# The ASGI app
# ---------------------------------------------------------------------------


def _problem(status: int, code: str, **extra: Any) -> JSONResponse:
    return JSONResponse(
        {"status": status, "code": code, **extra},
        status_code=status,
        headers=_NO_STORE,
        media_type=PROBLEM,
    )


class PersonalArea:
    """The three routes behind the check chain; one audit row per request."""

    def __init__(
        self,
        settings: Settings,
        *,
        authz: ServerAuthz,
        audit: AuditSink,
        refusals: RefusalCache,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        language: LanguageSync | None = None,
    ) -> None:
        self._settings = settings
        self._authz = authz
        self._audit = audit
        self._refusals = refusals
        self._transport = transport
        self._clock = clock
        self._language = language

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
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
            logger.info("Personal area refused: %s (%s)", denied.reason.value, operation)
            return JSONResponse(
                denied.envelope.to_dict(),
                status_code=denied.status,
                headers=_NO_STORE,
                media_type=PROBLEM,
            )
        data_class = "internal" if operation != ROUTES[EXPORT_PATH] else DATA_CLASS
        try:
            body = await self._run(operation, principal, token)
        except RefusedError as refused:
            await self._record(principal, operation, "denied", refused.audit_code, data_class)
            return _problem(refused.status, refused.code, **refused.extra)
        except EnvelopeError as exc:
            if exc.code == ACCESS:
                await self._record(principal, operation, "denied", ACCESS, data_class)
                return _problem(403, "forbidden")
            await self._record(principal, operation, "error", exc.code, data_class)
            return _problem(502, "unreachable")
        except Exception as exc:
            logger.error("Personal area failed: %s (%s)", exc.__class__.__name__, operation)
            await self._record(principal, operation, "error", INTERNAL, data_class)
            return _problem(500, "internal_error")
        await self._record(principal, operation, "allowed", None, data_class)
        return JSONResponse(body, headers=_NO_STORE)

    async def _run(self, operation: str, principal: Principal, token: str) -> dict[str, Any]:
        if principal.azp != ME_CLIENT:
            raise RefusedError(403, "forbidden", ACCESS)
        if operation == ROUTES[SETTINGS_PATH]:
            return {"contract": CONTRACT, "module": MODULE, "groups": {}}
        if operation == ROUTES[EXPORT_PATH]:
            self._step_up(principal)
        if self._refusals.refused(principal.sub):
            raise RefusedError(403, "forbidden", ACCESS)
        if self._language is not None:
            # In the background; never delays or fails the answer to Mein Bereich.
            self._language.schedule(principal, token)

        def unknown_user() -> None:
            self._refusals.remember(principal.sub)
            logger.info("EspoCRM did not admit the identity of a token (%s)", operation)

        timeout = (
            SUMMARY_REQUEST_TIMEOUT if operation == ROUTES[SUMMARY_PATH] else EXPORT_REQUEST_TIMEOUT
        )
        async with espocrm_client(
            self._settings.espocrm_url,
            token,
            token_header=self._settings.espocrm_token_header,
            correlation_id=principal.correlation_id,
            http_timeout=min(timeout, self._settings.espocrm_http_timeout),
            on_unknown_user=unknown_user,
            transport=self._transport,
        ) as client:
            if operation == ROUTES[SUMMARY_PATH]:
                return await summary(client)
            return await export(client)

    def _step_up(self, principal: Principal) -> None:
        """The export holds personal data: a sign-in at most 300 s old (contract 3.6)."""
        auth_time = principal.auth_time
        age = self._clock() - auth_time if auth_time else None
        if age is None or not -CLOCK_LEEWAY <= age <= STEP_UP_MAX_AGE:
            raise RefusedError(403, "step_up_required", ACCESS, max_age=STEP_UP_MAX_AGE)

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


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


class Certificate:
    """The server certificate of the platform PKI, renewed without a restart.

    Each handshake takes the newest context through the SNI callback, so a renewal
    (a changed ``generation`` file) never touches a context in use.
    """

    def __init__(self, folder: Path | str) -> None:
        self._folder = Path(folder)
        self._lock = threading.Lock()
        self._generation: bytes | None = None
        self._current: ssl.SSLContext | None = None

    @property
    def ready(self) -> bool:
        return all((self._folder / name).is_file() for name in ("tls.crt", "tls.key"))

    def _stamp(self) -> bytes:
        try:
            return (self._folder / "generation").read_bytes()
        except OSError:
            return b""

    def _build(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self._folder / "tls.crt", self._folder / "tls.key")
        return context

    def reload(self) -> bool:
        """Load the files again when ``generation`` changed; True when a context is ready."""
        stamp = self._stamp()
        with self._lock:
            if self._current is not None and stamp == self._generation:
                return True
            try:
                context = self._build()
            except (OSError, ssl.SSLError) as exc:
                logger.error("Personal area certificate not loaded: %s", exc.__class__.__name__)
                return self._current is not None
            self._current = context
            self._generation = stamp
            logger.info("Personal area certificate loaded")
            return True

    def context(self) -> ssl.SSLContext:
        """The listener's context: it hands every handshake to the newest one."""
        if not self.reload():
            raise RuntimeError("no certificate")
        assert self._current is not None
        base = self._build()

        def newest(sock: ssl.SSLObject, _name: str | None, _ctx: ssl.SSLContext) -> None:
            with self._lock:
                if self._current is not None:
                    sock.context = self._current

        base.sni_callback = newest
        return base


def serve(app: PersonalArea, settings: Settings, stop: threading.Event | None = None) -> None:
    """Run the TLS listener (blocking; in its own thread next to the MCP server)."""
    import uvicorn

    stop = stop or threading.Event()
    certificate = Certificate(settings.me_tls_dir or "")
    while not certificate.ready or not certificate.reload():
        logger.warning("Personal area waits for its certificate in %s", settings.me_tls_dir)
        if stop.wait(30):
            return

    def watch() -> None:
        while not stop.wait(60):
            certificate.reload()

    threading.Thread(target=watch, name="me-tls-watch", daemon=True).start()
    config = uvicorn.Config(
        app,
        host=settings.mcp_host,
        port=settings.me_port,
        ssl_certfile=str(Path(settings.me_tls_dir or "") / "tls.crt"),
        ssl_context_factory=lambda _config, _default: certificate.context(),
        log_level=settings.log_level.lower(),
        access_log=False,
        server_header=False,
        lifespan="off",
    )
    logger.info("Personal area on port %d (TLS)", settings.me_port)
    uvicorn.Server(config).run()
