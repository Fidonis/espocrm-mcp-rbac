"""FastMCP server assembly: tools, check chain middleware and the Starlette app."""

from __future__ import annotations

import logging

import httpx
from fastmcp import FastMCP
from papaia_kit.authz import AuditSink, RevocationSource
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from auth.audit import DeliveringAudit, build_audit
from auth.authz import AllowListSource, JwksFetcher, RevocationFileSource, ServerAuthz
from auth.refusals import RefusalCache
from config import Settings

from .errors import EnvelopeMiddleware
from .language import LanguageSync, PreferencesReader, build_reader
from .middleware import AuthzMiddleware
from .personal import PersonalArea
from .tasks import TaskRoutes, TaskRoutesMiddleware
from .tools import Runner, register_tools

logger = logging.getLogger(__name__)

INSTRUCTIONS = (
    "Tool server for EspoCRM: accounts, contacts, opportunities, activities, notes, "
    "calls and tasks. Every call acts in EspoCRM as the identity of the token, and "
    "EspoCRM's own rights decide what is visible and what may be changed. "
    "describe_access and check_access tell the caller's own rights."
)


async def _health(_request: Request) -> JSONResponse:
    # healthz.v1: the status only, no versions, names or reasons.
    return JSONResponse({"status": "ok"})


def revocation_source(settings: Settings) -> RevocationSource | None:
    if settings.authz_revocations_disabled:
        logger.warning(
            "Revocation list disabled (AUTHZ_REVOCATIONS_DISABLED); allowed for a local "
            "test only, never in production"
        )
        return None
    assert settings.authz_revocations_file is not None  # checked by Settings
    return RevocationFileSource(settings.authz_revocations_file)


def create_app(
    settings: Settings,
    *,
    audit: AuditSink | None = None,
    jwks_transport: httpx.BaseTransport | None = None,
    espocrm_transport: httpx.AsyncBaseTransport | None = None,
    prefs_reader: PreferencesReader | None = None,
) -> Starlette:
    """Build the ASGI app: MCP route behind the check chain, the task routes of
    "Meine Aufgaben", plus /health and /healthz.

    ``app.state.personal_area`` holds the personal area's app, which ``main`` serves
    on its own TLS port while ``ME_TLS_DIR`` is set. ``app.state.audit`` is the
    audit sink built from the settings (None when ``audit`` is given); ``main``
    starts its delivery loop. ``app.state.language`` applies the language of Mein
    Bereich (None while off). ``prefs_reader`` replaces the token exchange and the
    prefs client (tests).
    """
    # httpx logs every request URL at INFO, and a URL to EspoCRM can carry a
    # search text: its request lines are never logged, whatever the level.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    delivering: DeliveringAudit | None = None
    sink: AuditSink
    if audit is None:
        delivering = build_audit(
            audit_file=settings.audit_file,
            outbox_file=settings.audit_outbox_file,
            client_dir=settings.audit_client_dir,
            ingest_url=settings.audit_ingest_url,
            writer_name=settings.audit_writer,
            source=settings.audit_source,
        )
        sink = delivering
    else:
        sink = audit
    authz = ServerAuthz(
        audience=settings.authz_audience,
        issuer=settings.oidc_issuer,
        trust=settings.authz_trust,
        writer=settings.audit_writer,
        upstream_origins=settings.upstream_origins(),
        allowlist=AllowListSource(settings.allowlist_file),
        jwks=JwksFetcher(
            settings.oidc_jwks_url,
            timeout=settings.oidc_jwks_timeout,
            transport=jwks_transport,
            ca_file=settings.oidc_ca_file,
        ),
        audit=sink,
        revocations=revocation_source(settings),
    )
    if authz.allowlist_error is not None:
        # Logged by the source; the server starts and refuses every token.
        authz.released_effects("-")

    refusals = RefusalCache(settings.espocrm_refusal_ttl)
    reader = prefs_reader if prefs_reader is not None else build_reader(settings)
    language = (
        LanguageSync(settings, reader, audit=sink, refusals=refusals, transport=espocrm_transport)
        if reader is not None and settings.prefs_url
        else None
    )
    runner = Runner(
        settings,
        audit=sink,
        refusals=refusals,
        transport=espocrm_transport,
        language=language,
    )
    mcp: FastMCP = FastMCP(name="espocrm-mcp-rbac", instructions=INSTRUCTIONS)
    mcp.add_middleware(EnvelopeMiddleware())
    register_tools(mcp, runner, settings)

    app: Starlette = mcp.http_app(
        path=settings.mcp_path,
        transport="streamable-http",
        json_response=True,
        stateless_http=True,
    )
    app.add_route("/health", _health, methods=["GET"])
    app.add_route("/healthz", _health, methods=["GET"])
    app.add_middleware(
        AuthzMiddleware,
        authz=authz,
        max_body_bytes=settings.mcp_max_body_bytes,
        task_clients=settings.task_client_set,
        audit=sink,
        writer=settings.audit_writer,
    )
    # The task routes of "Meine Aufgaben" on the same port, outside the MCP check:
    # plain REST reads with the same chain, audit sink and refusal memory.
    app.add_middleware(
        TaskRoutesMiddleware,
        tasks=TaskRoutes(
            settings, authz=authz, audit=sink, refusals=refusals, transport=espocrm_transport
        ),
    )
    # The personal area: its own app on its own TLS port (main.py), with the same
    # chain, audit sink and refusal memory as the tools.
    app.state.personal_area = PersonalArea(
        settings,
        authz=authz,
        audit=sink,
        refusals=refusals,
        transport=espocrm_transport,
        language=language,
    )
    app.state.audit = delivering
    app.state.language = language
    return app
