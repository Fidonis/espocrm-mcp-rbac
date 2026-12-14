"""The check chain in front of every MCP request."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from papaia_kit.authz import AuthzDenied, Effect, IdentityKind
from papaia_kit.errors import CONTENT_TYPE, parse_envelope

from auth.authz import AllowListSource, RevocationFileSource, ServerAuthz, identity_rule
from conftest import (
    ACCOUNT_ID,
    ALLOWLIST,
    ALLOWLIST_CLIENTS,
    AUDIENCE,
    FOREIGN,
    ISSUER,
    PERSON_SUB,
    READER,
    SERVICE,
    Harness,
    Keys,
    structured,
    write_allowlist,
)

pytestmark = pytest.mark.anyio

ACCOUNTS = {"total": 1, "list": [{"id": ACCOUNT_ID, "name": "Muster GmbH"}]}


def _refused(response: httpx.Response, status: int, cls: str, cid: str) -> dict[str, Any]:
    assert response.status_code == status
    assert response.headers["content-type"] == CONTENT_TYPE
    body: dict[str, Any] = response.json()
    parsed = parse_envelope(body)
    assert parsed.error_class.value == cls
    assert body["correlation_id"] == cid
    return body


def _denied_rows(harness: Harness) -> list[dict[str, Any]]:
    return [row for row in harness.audit if row["result"] == "denied"]


async def test_allowed_read_passes_the_same_token_to_espocrm(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    token = make_token()
    route = harness.espocrm.get("/api/v1/Account").respond(json=ACCOUNTS)
    message = await harness.call("find_account", {"q": "Muster"}, token=token, cid="cid-read-1")
    result = structured(message)
    assert result["accounts"][0]["name"] == "Muster GmbH"
    sent = route.calls.last.request
    assert sent.headers["x-oidc-token"] == token
    assert sent.headers["x-papaia-correlation-id"] == "cid-read-1"
    assert "authorization" not in sent.headers
    # A read by a person is no audit event.
    assert harness.audit == []


async def test_missing_token_is_unauthenticated(harness: Harness) -> None:
    response = await harness.rpc("tools/list", cid="cid-none")
    _refused(response, 401, "unauthenticated", "cid-none")
    assert response.headers["www-authenticate"].startswith("Bearer")


async def test_refused_azp(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.get("/api/v1/Account").respond(json=ACCOUNTS)
    token = make_token(azp=FOREIGN)
    params = {"name": "find_account", "arguments": {"q": "x"}}
    response = await harness.rpc("tools/call", params, token=token, cid="cid-azp")
    _refused(response, 401, "unauthenticated", "cid-azp")
    assert not route.called
    (row,) = _denied_rows(harness)
    assert row["azp"] == FOREIGN
    assert row["operation"] == "find_account"
    assert row["error_code"] == "PK-AUTH-001"


async def test_foreign_audience_and_several_audiences(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    for aud in ("mcp-kit-foreign", [AUDIENCE, "mcp-kit-foreign"]):
        response = await harness.rpc("tools/list", token=make_token(aud=aud), cid="cid-aud")
        _refused(response, 401, "unauthenticated", "cid-aud")
    # The chat client's shared token is refused at trust addon as well.
    token = make_token(azp="librechat", aud=[AUDIENCE, "mcp-kit-foreign"])
    response = await harness.rpc("tools/list", token=token, cid="cid-aud")
    _refused(response, 401, "unauthenticated", "cid-aud")
    assert len(_denied_rows(harness)) == 3


async def test_refused_effect(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.post("/api/v1/Note").respond(json={"id": "6560a1b2c3d4e5f6a"})
    token = make_token(azp=READER)  # released for read only
    args = {"parent_type": "Account", "parent_id": ACCOUNT_ID, "text": "secret note text"}
    params = {"name": "add_note", "arguments": args}
    response = await harness.rpc("tools/call", params, token=token, cid="cid-effect")
    _refused(response, 403, "forbidden_or_not_found", "cid-effect")
    assert not route.called
    (row,) = _denied_rows(harness)
    assert (row["operation"], row["effect"], row["azp"]) == ("add_note", "write", READER)
    # The same client may still read.
    harness.espocrm.get("/api/v1/Account").respond(json=ACCOUNTS)
    structured(await harness.call("find_account", {"q": "x"}, token=token))


async def test_missing_role(harness: Harness, make_token: Callable[..., str]) -> None:
    for roles in ([], ["paperless-user"], None):
        response = await harness.rpc("tools/list", token=make_token(roles=roles), cid="cid-r")
        _refused(response, 403, "forbidden_or_not_found", "cid-r")
    admin = make_token(roles=["espocrm-admin"])
    response = await harness.rpc("tools/list", token=admin)
    assert response.status_code == 200


async def test_service_identity_needs_no_role(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    token = make_token(service=True)
    route = harness.espocrm.get("/api/v1/Account").respond(json=ACCOUNTS)
    result = structured(await harness.call("find_account", {"q": "x"}, token=token, cid="cid-s"))
    assert result["count"] == 1
    assert route.calls.last.request.headers["x-oidc-token"] == token
    # Every call under a service account is an audit event.
    (row,) = harness.audit
    assert row["identity_kind"] == "service"
    assert row["service_account"] == SERVICE
    assert row["result"] == "allowed"
    assert row["correlation_id"] == "cid-s"


async def test_service_token_of_a_person_client_is_refused(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    # A person client's token without a session id is malformed, never a service.
    token = make_token(sid=None)
    response = await harness.rpc("tools/list", token=token, cid="cid-sid")
    _refused(response, 401, "unauthenticated", "cid-sid")


async def test_scope_claim_is_no_role(harness: Harness, make_token: Callable[..., str]) -> None:
    token = make_token(roles=None, scope="espocrm-user aud-mcp-espocrm")
    response = await harness.rpc("tools/list", token=token, cid="cid-scope")
    _refused(response, 403, "forbidden_or_not_found", "cid-scope")


async def test_expired_and_foreign_issuer(harness: Harness, make_token: Callable[..., str]) -> None:
    now = int(time.time())
    for token in (
        make_token(iat=now - 900, exp=now - 600),
        make_token(iss="https://other.example.test/realms/papaia"),
        make_token(typ="ID"),
    ):
        response = await harness.rpc("tools/list", token=token, cid="cid-bad")
        _refused(response, 401, "unauthenticated", "cid-bad")


async def test_allowlist_is_read_again_when_it_changes(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    token = make_token(azp=READER)
    assert (await harness.rpc("tools/list", token=token)).status_code == 200
    clients = {k: v for k, v in ALLOWLIST_CLIENTS.items() if k != READER}
    narrowed = {"version": 1, "audiences": {AUDIENCE: clients}}
    write_allowlist(harness.allowlist_dir, narrowed)
    response = await harness.rpc("tools/list", token=token, cid="cid-gone")
    _refused(response, 401, "unauthenticated", "cid-gone")


def test_missing_or_invalid_allowlist_refuses_everything(tmp_path: Path) -> None:
    source = AllowListSource(tmp_path / "azp-allowlist.json")
    assert source.current().clients(AUDIENCE) == {}
    assert source.error is not None
    (tmp_path / "azp-allowlist.json").write_text('{"version": 1, "audiences": {}, "x": 1}')
    assert source.current().clients(AUDIENCE) == {}
    write_allowlist(tmp_path, ALLOWLIST)
    assert READER in source.current().clients(AUDIENCE)
    assert source.error is None


def test_identity_rule(make_token: Callable[..., str]) -> None:
    kinds, roles, free = identity_rule(make_token())
    assert kinds == {IdentityKind.PERSON} and roles and not free
    kinds, roles, free = identity_rule(make_token(service=True))
    assert kinds == {IdentityKind.SERVICE} and roles == frozenset() and free
    # Garbage is judged by the stricter person rule; the chain refuses it anyway.
    assert identity_rule("not-a-token")[0] == {IdentityKind.PERSON}


def _authz(tmp_path: Path, keys: Keys, revocations: Any, rows: list[dict[str, Any]]) -> ServerAuthz:
    write_allowlist(tmp_path, ALLOWLIST)
    return ServerAuthz(
        audience=AUDIENCE,
        issuer=ISSUER,
        trust="addon",
        writer="mcp-espocrm/espocrm-mcp",
        upstream_origins={},
        allowlist=AllowListSource(tmp_path / "azp-allowlist.json"),
        jwks=lambda: keys.jwks,
        audit=rows.append,
        revocations=revocations,
    )


def test_revocation_list_from_file(
    tmp_path: Path, keys: Keys, make_token: Callable[..., str]
) -> None:
    now = int(time.time())
    revocations = tmp_path / "revocations.json"
    revocations.write_text(
        json.dumps(
            {
                "seq": 7,
                "issued_at": now,
                "entries": [{"sub": PERSON_SUB, "since": now + 10, "reason": "offboarded"}],
            }
        )
    )
    rows: list[dict[str, Any]] = []
    authz = _authz(tmp_path, keys, RevocationFileSource(revocations), rows)
    with pytest.raises(AuthzDenied) as denied:
        authz.check(
            make_token(),
            operation="find_account",
            effect=Effect.READ,
            correlation_id="cid-rev",
            origin_header=None,
        )
    assert denied.value.envelope.error_class.value == "identity_revoked"
    assert authz.revocation_status().state.value == "loaded"
    # Another subject passes.
    principal = authz.check(
        make_token(service=True),
        operation="find_account",
        effect=Effect.READ,
        correlation_id=None,
        origin_header=None,
    )
    assert principal.identity_kind is IdentityKind.SERVICE


def test_revocations_disabled_is_reported(
    tmp_path: Path, keys: Keys, make_token: Callable[..., str]
) -> None:
    authz = _authz(tmp_path, keys, None, [])
    assert authz.revocation_status().state.value == "disabled"


def test_settings_require_a_revocation_decision(tmp_path: Path) -> None:
    from config import Settings

    with pytest.raises(ValueError, match="AUTHZ_REVOCATIONS"):
        Settings(_env_file=None, oidc_issuer=ISSUER, oidc_jwks_url="https://k.test/certs")  # type: ignore[call-arg]


async def test_health_needs_no_token(harness: Harness) -> None:
    for path in ("/health", "/healthz"):
        response = await harness.client.get(path)
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
