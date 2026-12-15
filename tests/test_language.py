"""The language of Mein Bereich applied to the person's EspoCRM preferences."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from papaia_kit.audit import validate_event
from papaia_kit.errors import ErrorClass
from papaia_kit.exchange import ExchangeError
from papaia_kit.ui.prefs import Preferences, PreferencesError
from starlette.applications import Starlette

from conftest import (
    ALLOWLIST,
    ESPOCRM,
    ME,
    PERSON_SUB,
    Harness,
    Keys,
    settings_for,
    structured,
    write_allowlist,
)
from mcp_app.language import build_reader
from mcp_app.server import create_app

pytestmark = pytest.mark.anyio

UID = "6560a1b2c3d4e5f99"
PREFS_URL = "http://prefs.test:8080"


@dataclass
class FakePrefs:
    """The reader: token exchange and GET /api/v1/preferences/me in one call."""

    locale: str = "de"
    etag: str = "e1"
    error: Exception | None = None
    calls: list[tuple[str, str]] = field(default_factory=list)

    def __call__(self, token: str, correlation_id: str) -> Preferences:
        self.calls.append((token, correlation_id))
        if self.error is not None:
            raise self.error
        return Preferences(self.locale, "light", "Europe/Berlin", {}, self.etag)


@dataclass
class FakeEspo:
    language: str | None = "en_US"
    put_status: int = 200
    puts: list[tuple[str, dict[str, Any], httpx.Headers]] = field(default_factory=list)

    def user(self, _request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "user": {"id": UID, "userName": "anna"},
                "preferences": {"id": UID, "language": self.language},
            },
        )

    def put(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.puts.append((request.url.path, body, request.headers))
        if self.put_status != 200:
            return httpx.Response(self.put_status, json={})
        self.language = body["language"]
        return httpx.Response(200, json={"id": UID, **body})


@dataclass
class Setup:
    harness: Harness
    app: Starlette
    prefs: FakePrefs
    espo: FakeEspo

    async def find(self, token: str) -> None:
        result = structured(await self.harness.call("find_account", {"q": "x"}, token=token))
        assert result == {"count": 0, "accounts": []}
        await self.app.state.language.drain()

    def rows(self) -> list[dict[str, Any]]:
        return [r for r in self.harness.audit if r.get("operation") == "apply_language"]


async def _setup(tmp_path: Path, keys: Keys, **overrides: Any) -> AsyncIterator[Setup]:
    settings = settings_for(tmp_path, prefs_url=PREFS_URL, **overrides)
    write_allowlist(Path(settings.azp_allowlist_dir), ALLOWLIST)
    audit: list[dict[str, Any]] = []
    prefs, espo = FakePrefs(), FakeEspo()

    def serve_jwks(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=keys.jwks)

    app = create_app(
        settings,
        audit=audit.append,
        jwks_transport=httpx.MockTransport(serve_jwks),
        prefs_reader=prefs,
    )
    with respx.mock(base_url=ESPOCRM, assert_all_called=False) as espocrm:
        espocrm.get("/api/v1/App/user").mock(side_effect=espo.user)
        espocrm.put(f"/api/v1/Preferences/{UID}").mock(side_effect=espo.put)
        espocrm.route(method="GET", path__startswith="/api/v1/").respond(
            json={"total": 0, "list": []}
        )
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://mcp.test"
            ) as client,
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app.state.personal_area),
                base_url="https://me.test",
            ) as me,
        ):
            harness = Harness(
                client=client,
                audit=audit,
                espocrm=espocrm,
                allowlist_dir=Path(settings.azp_allowlist_dir),
                personal=me,
            )
            yield Setup(harness, app, prefs, espo)


@pytest.fixture
async def setup(tmp_path: Path, keys: Keys) -> AsyncIterator[Setup]:
    async for value in _setup(tmp_path, keys):
        yield value


@pytest.fixture
async def setup_recheck(tmp_path: Path, keys: Keys) -> AsyncIterator[Setup]:
    async for value in _setup(tmp_path, keys, prefs_recheck_seconds=0):
        yield value


async def test_first_call_applies_the_language_with_the_persons_token(
    setup: Setup, make_token: Callable[..., str]
) -> None:
    token = make_token()
    await setup.find(token)
    assert len(setup.prefs.calls) == 1
    assert setup.prefs.calls[0][0] == token
    ((path, body, headers),) = setup.espo.puts
    assert path == f"/api/v1/Preferences/{UID}"
    assert body == {"language": "de_DE"}
    # The person's own token, as for every tool call; no service account.
    assert headers["x-oidc-token"] == token
    (row,) = setup.rows()
    validate_event({**row, "source_seq": 1})
    assert row["result"] == "allowed"
    assert row["effect"] == "write"
    assert row["sub"] == PERSON_SUB
    assert row["object_ref"] == {"type": "user", "id": UID}
    assert row["detail"] == {"objects": ["preferences.language"]}
    assert "de_DE" not in json.dumps(row)


async def test_once_per_window(setup: Setup, make_token: Callable[..., str]) -> None:
    token = make_token()
    await setup.find(token)
    await setup.find(token)
    await setup.find(make_token())
    assert len(setup.prefs.calls) == 1
    assert len(setup.espo.puts) == 1
    assert len(setup.rows()) == 1


async def test_an_unchanged_etag_writes_nothing(
    setup_recheck: Setup, make_token: Callable[..., str]
) -> None:
    setup = setup_recheck
    await setup.find(make_token())
    # The person changes the language in EspoCRM itself; prefs did not change.
    setup.espo.language = "en_US"
    await setup.find(make_token())
    assert len(setup.prefs.calls) == 2
    assert len(setup.espo.puts) == 1
    assert len(setup.rows()) == 1


async def test_a_changed_language_is_applied_again(
    setup_recheck: Setup, make_token: Callable[..., str]
) -> None:
    setup = setup_recheck
    await setup.find(make_token())
    setup.prefs.locale, setup.prefs.etag = "en", "e2"
    await setup.find(make_token())
    assert [body for _, body, _ in setup.espo.puts] == [
        {"language": "de_DE"},
        {"language": "en_US"},
    ]
    assert len(setup.rows()) == 2


async def test_browser_sets_nothing(setup: Setup, make_token: Callable[..., str]) -> None:
    setup.prefs.locale = "browser"
    await setup.find(make_token())
    assert setup.espo.puts == []
    assert setup.rows() == []


async def test_the_same_language_in_espocrm_writes_nothing(
    setup: Setup, make_token: Callable[..., str]
) -> None:
    setup.espo.language = "de_DE"
    await setup.find(make_token())
    assert setup.espo.puts == []
    assert setup.rows() == []


@pytest.mark.parametrize(
    "error",
    [
        ExchangeError(
            ErrorClass.FORBIDDEN_OR_NOT_FOUND,
            "chain_not_declared",
            audience="papaia-prefs",
            correlation_id="c",
        ),
        PreferencesError(ErrorClass.UPSTREAM_UNAVAILABLE, "transport"),
        RuntimeError("anything"),
    ],
)
async def test_a_failing_read_never_fails_the_call(
    setup_recheck: Setup, make_token: Callable[..., str], error: Exception
) -> None:
    setup = setup_recheck
    setup.prefs.error = error
    await setup.find(make_token())
    assert setup.espo.puts == []
    assert setup.rows() == []
    # The next window tries again.
    setup.prefs.error = None
    await setup.find(make_token())
    assert len(setup.espo.puts) == 1


async def test_espocrm_refusing_the_write_is_audited_and_retried(
    setup_recheck: Setup, make_token: Callable[..., str]
) -> None:
    setup = setup_recheck
    setup.espo.put_status = 403
    await setup.find(make_token())
    (row,) = setup.rows()
    validate_event({**row, "source_seq": 1})
    assert row["result"] == "denied"
    assert row["error_code"] == "PK-ACCESS-001"
    setup.espo.put_status = 200
    await setup.find(make_token())
    assert [r["result"] for r in setup.rows()] == ["denied", "allowed"]


async def test_a_service_account_has_no_preferences(
    setup: Setup, make_token: Callable[..., str]
) -> None:
    await setup.find(make_token(service=True))
    assert setup.prefs.calls == []


async def test_the_personal_area_applies_it_too(
    setup: Setup, make_token: Callable[..., str]
) -> None:
    assert setup.harness.personal is not None
    response = await setup.harness.personal.get(
        "/api/v1/me/data/summary",
        headers={"authorization": f"Bearer {make_token(azp=ME)}"},
    )
    assert response.status_code == 200
    await setup.app.state.language.drain()
    assert len(setup.espo.puts) == 1


async def test_off_without_prefs_url(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    app = create_app(settings, audit=list[dict[str, Any]]().append, prefs_reader=FakePrefs())
    assert app.state.language is None
    assert build_reader(settings) is None


def test_the_reader_needs_its_settings(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="mcp_app.language"):
        assert build_reader(settings_for(tmp_path, prefs_url=PREFS_URL)) is None
    assert "PREFS_CLIENT_SECRET_FILE unset" in caplog.text


def test_the_kit_refuses_a_received_token_chain_for_this_client(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # The tokens this server receives carry the caller's azp; the kit exchanges such
    # a token only for a registered audience whose client has the token exchange.
    # Until the register and the realm allow it for mcp-espocrm, the feature is off.
    secret = tmp_path / "secret"
    secret.write_text("s3cret-value-for-the-test\n", encoding="utf-8")
    settings = settings_for(tmp_path, prefs_url=PREFS_URL, prefs_client_secret_file=str(secret))
    assert settings.token_endpoint.endswith("/protocol/openid-connect/token")
    with caplog.at_level(logging.WARNING, logger="mcp_app.language"):
        assert build_reader(settings) is None
    assert "has no token exchange" in caplog.text
    assert "s3cret" not in caplog.text
