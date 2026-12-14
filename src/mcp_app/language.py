"""The person's language of Mein Bereich, applied to their EspoCRM preferences.

A person sets the language in Mein Bereich; the core service ``prefs`` keeps it.
EspoCRM keeps a language of its own per user (``Preferences.language``). On the
first call of a person in this process (a tool call or a request of the
personal area), and again once ``PREFS_RECHECK_SECONDS`` have passed, this
module:

1. exchanges the person's token for the audience ``papaia-prefs`` with the kit's
   exchange client (``papaia_kit.exchange``) and reads
   ``GET /api/v1/preferences/me`` with the kit's preferences client;
2. compares the record's ``etag`` with the last one applied for the subject and
   stops when it is unchanged;
3. maps ``locale`` (``de`` -> ``de_DE``, ``en`` -> ``en_US``; ``browser`` sets
   nothing) and, when EspoCRM holds another language, writes
   ``Preferences.language`` with the person's own token, exactly as a tool call
   does. No service account touches a person's preferences;
4. writes one ``papaia.audit/1`` row per write (``apply_language``), with the
   field name in ``detail.objects`` and never the value.

The work runs as a background task: it never delays or fails the call that
started it. Failures are logged by reason, never with a token or a value, and
the next window tries again. Off while ``PREFS_URL`` is unset.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anyio.to_thread
import httpx
from papaia_kit.authz import AuditSink, IdentityKind, Principal
from papaia_kit.exchange import ClientSecret, ExchangeClient, ExchangeError
from papaia_kit.ui.prefs import AUDIENCE, Preferences, PreferencesClient, PreferencesError

from auth.audit import operation_row
from auth.authz import CATALOG_ID
from auth.refusals import RefusalCache
from config import Settings
from espocrm.client import ID_PATTERN, EspoClient, espocrm_client

from .errors import ACCESS, INTERNAL, UPSTREAM, EnvelopeError

logger = logging.getLogger(__name__)

# locale of prefs -> EspoCRM language; "browser" has no EspoCRM counterpart.
LANGUAGES = {"de": "de_DE", "en": "en_US"}
OPERATION = "apply_language"
FIELD = "preferences.language"
# Subjects remembered per process; the oldest are dropped beyond this.
MAX_SUBJECTS = 10_000

# (person's token, correlation id) -> the person's preferences. Blocking.
PreferencesReader = Callable[[str, str], Preferences]


class LanguageSync:
    """Schedules and runs the comparison for one person at a time."""

    def __init__(
        self,
        settings: Settings,
        reader: PreferencesReader,
        *,
        audit: AuditSink,
        refusals: RefusalCache,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._reader = reader
        self._audit = audit
        self._refusals = refusals
        self._transport = transport
        self._clock = clock
        self._checked: OrderedDict[str, float] = OrderedDict()
        self._applied: OrderedDict[str, str] = OrderedDict()
        # The personal area runs its own event loop in another thread.
        self._lock = threading.Lock()
        self._tasks: set[asyncio.Task[None]] = set()

    def schedule(self, principal: Principal, token: str) -> None:
        """Start the comparison for this person when it is due; returns at once."""
        if principal.identity_kind is not IdentityKind.PERSON:
            return
        if self._refusals.refused(principal.sub):
            return
        now = self._clock()
        with self._lock:
            last = self._checked.get(principal.sub)
            if last is not None and now - last < self._settings.prefs_recheck_seconds:
                return
            _remember(self._checked, principal.sub, now)
        task = asyncio.get_running_loop().create_task(self._guarded(principal, token))
        with self._lock:
            self._tasks.add(task)
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[None]) -> None:
        with self._lock:
            self._tasks.discard(task)

    async def drain(self) -> None:
        """Wait for the running comparisons (shutdown, tests)."""
        loop = asyncio.get_running_loop()
        while True:
            with self._lock:
                tasks = [t for t in self._tasks if t.get_loop() is loop]
            if not tasks:
                return
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _guarded(self, principal: Principal, token: str) -> None:
        try:
            await self.apply(principal, token)
        except Exception as exc:
            logger.warning("Language not applied: %s", exc.__class__.__name__)

    async def apply(self, principal: Principal, token: str) -> None:
        cid = principal.correlation_id
        try:
            prefs = await anyio.to_thread.run_sync(self._reader, token, cid)
        except ExchangeError as exc:
            logger.info("Language not read: token exchange refused (%s)", exc.reason)
            return
        except PreferencesError as exc:
            logger.info("Language not read: prefs answered %s (%s)", exc.error_class, exc.reason)
            return
        with self._lock:
            if self._applied.get(principal.sub) == prefs.etag:
                return
        language = LANGUAGES.get(prefs.locale)
        # "browser": EspoCRM keeps what it has.
        changed = None if language is None else await self._write(principal, token, language)
        if language is None or changed is not None:
            # Only once EspoCRM holds the language; a failed write is tried again.
            with self._lock:
                _remember(self._applied, principal.sub, prefs.etag)

    async def _write(self, principal: Principal, token: str, language: str) -> bool | None:
        """Set the language in EspoCRM as the person; True when written, None on failure."""
        settings = self._settings

        def unknown_user() -> None:
            self._refusals.remember(principal.sub)

        uid: str | None = None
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
                uid, current = await _current_language(client)
                if current == language:
                    return False
                await client.put(f"/Preferences/{uid}", {"language": language})
        except EnvelopeError as exc:
            if uid is None:
                # Nothing was written; the person's own user could not be read.
                logger.info("Language not applied: EspoCRM user not readable (%s)", exc.code)
                return None
            await self._record(
                principal, uid, "denied" if exc.code == ACCESS else "error", exc.code
            )
            return None
        except Exception:
            if uid is not None:
                await self._record(principal, uid, "error", INTERNAL)
            raise
        await self._record(principal, uid, "allowed", None)
        return True

    async def _record(
        self, principal: Principal, uid: str, result: str, error_code: str | None
    ) -> None:
        row = operation_row(
            principal,
            writer=self._settings.audit_writer,
            catalog_id=CATALOG_ID,
            operation=OPERATION,
            effect="write",
            result=result,
            data_class="internal",
            error_code=error_code,
            object_ref={"type": "user", "id": uid},
            detail={"objects": [FIELD]},
        )
        await anyio.to_thread.run_sync(self._audit, row)


async def _current_language(client: EspoClient) -> tuple[str, Any]:
    """The person's EspoCRM user id and the language EspoCRM holds for them."""
    answer = await client.get("/App/user")
    user = answer.get("user") if isinstance(answer, dict) else None
    uid = user.get("id") if isinstance(user, dict) else None
    if not isinstance(uid, str) or not ID_PATTERN.fullmatch(uid):
        raise EnvelopeError(UPSTREAM)
    prefs = answer.get("preferences") if isinstance(answer, dict) else None
    return uid, prefs.get("language") if isinstance(prefs, dict) else None


def _remember(store: OrderedDict[str, Any], key: str, value: Any) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > MAX_SUBJECTS:
        store.popitem(last=False)


def build_reader(settings: Settings) -> PreferencesReader | None:
    """The reader of the settings, or None (off) with one warning when it cannot be built.

    The kit's exchange client takes a received token (one whose ``azp`` is the
    calling client) only for an audience it declares as ``downstream``, and only a
    client that is itself a registered audience may declare one. Where the kit
    refuses that, the feature stays off and says so once at start.
    """
    if not settings.prefs_url:
        return None
    try:
        endpoint = settings.token_endpoint
        if not endpoint:
            raise ValueError("PREFS_TOKEN_ENDPOINT unset and not derivable from OIDC_JWKS_URL")
        if not settings.prefs_client_secret_file:
            raise ValueError("PREFS_CLIENT_SECRET_FILE unset")
        secret = Path(settings.prefs_client_secret_file).read_text(encoding="utf-8").strip()
        exchange = ExchangeClient(
            token_endpoint=endpoint,
            client_id=settings.prefs_client_id,
            auth=ClientSecret(secret),
            downstream=[AUDIENCE],
            timeout=settings.prefs_timeout,
        )
        prefs = PreferencesClient(settings.prefs_url, timeout=settings.prefs_timeout)
    except (ValueError, TypeError, OSError) as exc:
        # The kit's messages name settings and client names, never a secret.
        reason = str(exc) if isinstance(exc, ValueError) else exc.__class__.__name__
        logger.warning("Language of Mein Bereich is not applied: %s", reason)
        return None

    def read(token: str, correlation_id: str) -> Preferences:
        exchanged = exchange.exchange(token, AUDIENCE, correlation_id=correlation_id)
        return prefs.get(exchanged.access_token, correlation_id=correlation_id)

    return read
