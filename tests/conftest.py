"""Shared fixtures: a local signing key, test tokens, the app and an MCP helper.

Tokens are signed with an RSA key generated for the test run and checked
against a JWKS served by an in-process transport; nothing touches the network.
EspoCRM is mocked with respx.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from config import Settings
from mcp_app.server import create_app

ISSUER = "https://login.example.test/realms/papaia"
JWKS_URL = "https://keycloak.example.test/realms/papaia/protocol/openid-connect/certs"
AUDIENCE = "mcp-espocrm"
ESPOCRM = "http://espocrm.test"
KID = "test-key-1"
PERSON_SUB = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
SERVICE_SUB = "0d9e8f7a-6b5c-4d3e-9f1a-2b3c4d5e6f70"
RELAY = "papaia-chat-relay"
READER = "papaia-work"
SERVICE = "svc-flow-events"
FOREIGN = "papaia-kit-testclient"
ME = "papaia-me"
ACCOUNT_ID = "6560a1b2c3d4e5f60"
CONTACT_ID = "6560a1b2c3d4e5f61"


@pytest.fixture
def anyio_backend() -> str:
    # Async tests run on anyio's pytest plugin (``pytestmark`` in each module),
    # which keeps an async fixture's setup and teardown in one task, as the
    # app's lifespan needs it.
    return "asyncio"


ALLOWLIST_CLIENTS: dict[str, list[str]] = {
    RELAY: ["read", "write", "check"],
    READER: ["read"],
    SERVICE: ["read", "write", "check"],
    ME: ["read"],
}
ALLOWLIST: dict[str, Any] = {"version": 1, "audiences": {AUDIENCE: ALLOWLIST_CLIENTS}}


@dataclass(frozen=True)
class Keys:
    private: rsa.RSAPrivateKey
    jwks: dict[str, Any]


@pytest.fixture(scope="session")
def keys() -> Keys:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public.update({"kid": KID, "alg": "RS256", "use": "sig"})
    return Keys(private=private, jwks={"keys": [public]})


@pytest.fixture
def make_token(keys: Keys) -> Callable[..., str]:
    """A signed access token of a person; keyword arguments override or drop claims."""

    def make(*, service: bool = False, **overrides: Any) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "azp": RELAY,
            "sub": PERSON_SUB,
            "sid": "8b7c6d5e-4f3a-4b2c-9d1e-0f1a2b3c4d5e",
            "typ": "Bearer",
            "iat": now,
            "exp": now + 300,
            "auth_time": now - 60,
            "preferred_username": "anna",
            "roles": ["espocrm-user"],
        }
        if service:
            claims.update({"azp": SERVICE, "sub": SERVICE_SUB, "roles": []})
            for name in ("sid", "auth_time", "preferred_username"):
                claims.pop(name)
        for name, value in overrides.items():
            if value is None:
                claims.pop(name, None)
            else:
                claims[name] = value
        return jwt.encode(claims, keys.private, algorithm="RS256", headers={"kid": KID})

    return make


@dataclass
class Harness:
    client: httpx.AsyncClient
    audit: list[dict[str, Any]]
    espocrm: respx.MockRouter
    allowlist_dir: Path
    jwks_fetches: list[int] = field(default_factory=list)
    # The personal area's app (its own TLS port in production).
    personal: httpx.AsyncClient | None = None

    async def rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        token: str | None = None,
        cid: str | None = None,
    ) -> httpx.Response:
        cid = cid or str(uuid.uuid4())
        headers = {
            "accept": "application/json, text/event-stream",
            "content-type": "application/json",
            "mcp-protocol-version": "2025-06-18",
            "x-papaia-correlation-id": cid,
        }
        if token is not None:
            headers["authorization"] = f"Bearer {token}"
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        return await self.client.post("/mcp", headers=headers, json=body)

    async def call(
        self, name: str, arguments: dict[str, Any], *, token: str, cid: str | None = None
    ) -> dict[str, Any]:
        cid = cid or str(uuid.uuid4())
        params = {"name": name, "arguments": arguments, "_meta": {"correlation_id": cid}}
        response = await self.rpc("tools/call", params, token=token, cid=cid)
        assert response.status_code == 200, response.text
        message: dict[str, Any] = response.json()
        return message


def settings_for(tmp_path: Path, **overrides: Any) -> Settings:
    allowlist_dir = tmp_path / "azp"
    allowlist_dir.mkdir(exist_ok=True)
    values: dict[str, Any] = {
        "oidc_issuer": ISSUER,
        "oidc_jwks_url": JWKS_URL,
        "azp_allowlist_dir": str(allowlist_dir),
        "authz_revocations_disabled": True,
        "espocrm_url": ESPOCRM,
        "espocrm_public_url": "https://crm.example.test",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


def write_allowlist(folder: Path, data: dict[str, Any]) -> None:
    # Replaced by rename, as the core does.
    staging = folder / ".azp-allowlist.json.tmp"
    staging.write_text(json.dumps(data), encoding="utf-8")
    staging.replace(folder / "azp-allowlist.json")


@pytest.fixture
async def harness(tmp_path: Path, keys: Keys) -> AsyncIterator[Harness]:
    async with open_harness(tmp_path, keys) as opened:
        yield opened


@asynccontextmanager
async def open_harness(
    tmp_path: Path,
    keys: Keys,
    allowlist: dict[str, Any] | None = None,
    **overrides: Any,
) -> AsyncIterator[Harness]:
    """The app with its settings changed by ``overrides`` and its own allow list."""
    settings = settings_for(tmp_path, **overrides)
    write_allowlist(Path(settings.azp_allowlist_dir), allowlist or ALLOWLIST)
    audit: list[dict[str, Any]] = []
    fetches: list[int] = []

    def serve_jwks(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == JWKS_URL
        fetches.append(1)
        return httpx.Response(200, json=keys.jwks)

    app = create_app(settings, audit=audit.append, jwks_transport=httpx.MockTransport(serve_jwks))
    with respx.mock(base_url=ESPOCRM, assert_all_called=False) as espocrm:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            me_transport = httpx.ASGITransport(app=app.state.personal_area)
            async with (
                httpx.AsyncClient(transport=transport, base_url="http://mcp.test") as c,
                httpx.AsyncClient(transport=me_transport, base_url="https://me.test") as me,
            ):
                yield Harness(
                    client=c,
                    audit=audit,
                    espocrm=espocrm,
                    allowlist_dir=Path(settings.azp_allowlist_dir),
                    jwks_fetches=fetches,
                    personal=me,
                )


def envelope(message: dict[str, Any]) -> dict[str, Any]:
    """The error.v1 envelope of a JSON-RPC error answer."""
    assert "error" in message, message
    data: dict[str, Any] = message["error"]["data"]
    return data


def structured(message: dict[str, Any]) -> dict[str, Any]:
    assert "result" in message, message
    result = message["result"]
    assert result.get("isError") is not True, result
    content: dict[str, Any] = result["structuredContent"]
    return content
