"""Server side of the shared check chain (``papaia_kit.authz``).

Every MCP request is checked by the kit's chain before anything else happens:
signature and exact issuer, access token type, a single audience (several only
at a ``trust: platform`` server and only from the chat client), ``azp`` in the
allow list of the own audience, identity kind, revocation list, module role and
the effect the allow list releases for that ``azp``. The ``scope`` claim is
never read.

Role rule of the catalog entry ``espocrm.crm``: a person needs ``espocrm-user``
or ``espocrm-admin`` in the flat ``roles`` claim. A service account needs no
module role; it is admitted by the allow list and by the EspoCRM user that
provisioning creates for it.

This module adds what the kit leaves to the server: reading the allow list from
its mounted folder (re-read when it changes, fail closed when it is missing or
invalid), fetching the realm keys with a short timeout, and the source of the
revocation list.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import ssl
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

import httpx
from papaia_kit.authz import (
    AuditSink,
    AzpAllowList,
    CheckChain,
    Effect,
    IdentityKind,
    JwksCache,
    Principal,
    Request,
    RevocationList,
    RevocationSource,
    RevocationStatus,
    ServerConfig,
)
from papaia_kit.names import InvalidClaims, person_id

logger = logging.getLogger(__name__)

CATALOG_ID = "espocrm.crm"
MODULE_ROLES = frozenset({"espocrm-user", "espocrm-admin"})

# The JWKS fetch runs under the key cache lock, so it must give up quickly.
MAX_JWKS_BYTES = 256 * 1024
# The kit asks the revocation loader to look at the list at least every 15 s.
REVOCATION_RELOAD_SECONDS = 15.0
MAX_REVOCATION_BYTES = 4 * 1024 * 1024

_EMPTY_ALLOWLIST = AzpAllowList(MappingProxyType({}))
_PERSONS = frozenset({IdentityKind.PERSON})
_SERVICES = frozenset({IdentityKind.SERVICE})


class AllowListSource:
    """``<folder>/azp-allowlist.json``, read again whenever the file changes.

    The core replaces the file by rename, so the folder is mounted, never the
    file. A missing, unreadable or invalid file yields an empty allow list, so
    the chain refuses every token (fail closed) until a valid file is in place.
    """

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._stamp: tuple[int, int, int] | None = None
        self._current = _EMPTY_ALLOWLIST
        self._error: str | None = "not loaded"

    @property
    def error(self) -> str | None:
        """Why the current list is empty by fault, or None when the file is valid."""
        return self._error

    def current(self) -> AzpAllowList:
        with self._lock:
            try:
                stat = os.stat(self._path)
            except OSError as exc:
                self._set_failed(None, f"cannot read {self._path}: {exc.__class__.__name__}")
                return self._current
            stamp = (stat.st_ino, stat.st_size, stat.st_mtime_ns)
            if stamp != self._stamp:
                try:
                    self._current = AzpAllowList.from_file(self._path)
                except (OSError, ValueError) as exc:
                    self._set_failed(stamp, f"invalid allow list {self._path}: {exc}")
                else:
                    self._stamp = stamp
                    self._error = None
                    logger.info("Loaded azp allow list %s", self._path)
            return self._current

    def _set_failed(self, stamp: tuple[int, int, int] | None, error: str) -> None:
        if error != self._error:
            logger.error("Refusing every token: %s", error)
        self._stamp = stamp
        self._current = _EMPTY_ALLOWLIST
        self._error = error


class JwksFetcher:
    """Fetches the realm's JWKS from a fixed address with a short timeout.

    No redirect is followed and no proxy variable of the environment is used.
    """

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 5.0,
        transport: httpx.BaseTransport | None = None,
        ca_file: str = "",
    ) -> None:
        self._url = url
        self._timeout = timeout
        self._transport = transport
        # Explicit, because trust_env=False also ignores SSL_CERT_FILE.
        self._verify: ssl.SSLContext | bool = (
            ssl.create_default_context(cafile=ca_file) if ca_file else True
        )

    def __call__(self) -> object:
        with httpx.Client(
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            verify=self._verify,
        ) as client:
            response = client.get(self._url, headers={"Accept": "application/json"})
            response.raise_for_status()
            raw = response.content
        if len(raw) > MAX_JWKS_BYTES:
            raise ValueError("JWKS answer too large")
        return json.loads(raw)


class RevocationFileSource:
    """Loader hook for step 5: ``revocations.json`` from the core's security state.

    Looks at the file at most every 15 s and parses it with
    ``RevocationList.from_dict``. Until a valid file was read it returns None,
    and the chain skips step 5 (the kit's ``not_loaded`` state, reported in the
    log). A file that later becomes unreadable or invalid keeps the last valid
    list. The kit defines no signed form of the list yet; checking its
    signature belongs here once it does.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        reload_seconds: float = REVOCATION_RELOAD_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._path = Path(path)
        self._reload = reload_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._checked_at: float | None = None
        self._stamp: tuple[int, int, int] | None = None
        self._current: RevocationList | None = None

    def __call__(self) -> RevocationList | None:
        with self._lock:
            now = self._clock()
            if self._checked_at is not None and now - self._checked_at < self._reload:
                return self._current
            self._checked_at = now
            try:
                stat = os.stat(self._path)
                stamp = (stat.st_ino, stat.st_size, stat.st_mtime_ns)
                if stamp == self._stamp:
                    return self._current
                if stat.st_size > MAX_REVOCATION_BYTES:
                    raise ValueError("revocation list too large")
                data = json.loads(self._path.read_bytes())
                self._current = RevocationList.from_dict(data)
                self._stamp = stamp
                logger.info("Loaded revocation list seq=%d", self._current.seq)
            except (OSError, ValueError) as exc:
                logger.error("Revocation list not loaded: %s", exc.__class__.__name__)
            return self._current


def _unverified_claims(token: str) -> Mapping[str, Any] | None:
    """The payload of a token before any check; used only to pick the route's rule.

    The chain verifies the same claims afterwards and refuses the token when
    its identity kind does not fit the rule chosen here, so a forged payload
    can only lead to a refusal.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    segment = parts[1]
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        claims = json.loads(raw)
    except (binascii.Error, ValueError):
        return None
    return claims if isinstance(claims, dict) else None


def identity_rule(token: str) -> tuple[frozenset[IdentityKind], frozenset[str], bool]:
    """``(identity_kinds, roles, no_role_required)`` for the request of ``token``.

    Persons need one of the module roles; a service account needs none. A
    token whose kind cannot be told is treated as a person, the stricter rule.
    """
    claims = _unverified_claims(token)
    kind = IdentityKind.PERSON
    if claims is not None:
        try:
            if person_id(claims) is None:
                kind = IdentityKind.SERVICE
        except (InvalidClaims, TypeError):
            kind = IdentityKind.PERSON
    if kind is IdentityKind.SERVICE:
        return _SERVICES, frozenset(), True
    return _PERSONS, MODULE_ROLES, False


class ServerAuthz:
    """The check chain of this server, rebuilt whenever the allow list changes.

    All settings are validated here, so a misconfigured server does not start.
    A valid allow list that the kit refuses for this server (a chain holder
    released without its upstream origin) fails closed like an invalid file.
    """

    def __init__(
        self,
        *,
        audience: str,
        issuer: str,
        trust: str,
        writer: str,
        upstream_origins: Mapping[str, Iterable[str]],
        allowlist: AllowListSource,
        jwks: Callable[[], object],
        audit: AuditSink,
        revocations: RevocationSource | None,
        jwks_max_age_seconds: float = 300.0,
    ) -> None:
        self._settings: dict[str, Any] = {
            "audience": audience,
            "issuer": issuer,
            "trust": trust,
            "writer": writer,
            "upstream_origins": {
                holder: list(origins) for holder, origins in upstream_origins.items()
            },
        }
        # Validates audience, issuer, trust, writer and upstream origins.
        ServerConfig(allowlist=_EMPTY_ALLOWLIST, **self._settings)
        self._allowlist = allowlist
        self._audit = audit
        self._revocations = revocations
        self._keys = JwksCache(jwks, max_age_seconds=jwks_max_age_seconds, clock=time.monotonic)
        self._lock = threading.Lock()
        self._chain_for: AzpAllowList | None = None
        self._chain: CheckChain | None = None
        self._config_error: str | None = None

    @property
    def allowlist_error(self) -> str | None:
        """Why every token is refused by configuration, or None."""
        return self._allowlist.error or self._config_error

    def released_effects(self, azp: str) -> frozenset[Effect]:
        """Effects the current allow list releases for ``azp`` at the own audience."""
        effects = self._allowlist.current().effects(self._settings["audience"], azp)
        return effects or frozenset()

    def revocation_status(self) -> RevocationStatus:
        return self._current_chain().revocation_status()

    def check(
        self,
        token: str,
        *,
        operation: str,
        effect: Effect,
        correlation_id: str | None,
        origin_header: str | None,
    ) -> Principal:
        """Run the chain for one request; raises ``AuthzDenied`` on refusal."""
        kinds, roles, no_role_required = identity_rule(token)
        request = Request(
            catalog_id=CATALOG_ID,
            operation=operation,
            effect=effect,
            identity_kinds=kinds,
            correlation_id=correlation_id,
            origin_header=origin_header,
            no_role_required=no_role_required,
            roles=roles,
        )
        return self._current_chain().check(token, request)

    def check_person(
        self,
        token: str,
        *,
        operation: str,
        correlation_id: str | None,
        origin_header: str | None,
    ) -> Principal:
        """The chain for a read that only a person with a module role may make.

        Used by the personal area: a service account is refused at the identity
        step, whatever its token says.
        """
        request = Request(
            catalog_id=CATALOG_ID,
            operation=operation,
            effect=Effect.READ,
            identity_kinds=_PERSONS,
            correlation_id=correlation_id,
            origin_header=origin_header,
            no_role_required=False,
            roles=MODULE_ROLES,
        )
        return self._current_chain().check(token, request)

    def _current_chain(self) -> CheckChain:
        allowlist = self._allowlist.current()
        with self._lock:
            if self._chain is None or allowlist is not self._chain_for:
                self._chain = self._build_chain(allowlist)
                self._chain_for = allowlist
            return self._chain

    def _build_chain(self, allowlist: AzpAllowList) -> CheckChain:
        try:
            config = ServerConfig(allowlist=allowlist, **self._settings)
            self._config_error = None
        except ValueError as exc:
            self._config_error = str(exc)
            logger.error("Refusing every token: %s", exc)
            config = ServerConfig(allowlist=_EMPTY_ALLOWLIST, **self._settings)
        return CheckChain(
            config, self._keys, audit=self._audit, revocations=self._revocations, lang="en"
        )
