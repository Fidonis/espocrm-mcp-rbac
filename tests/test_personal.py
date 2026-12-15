"""The personal area for Mein Bereich: check chain, papaia-me only, counts, export, TLS."""

from __future__ import annotations

import asyncio
import datetime as dt
import ssl
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conftest import ALLOWLIST, AUDIENCE, ME, READER, Harness, settings_for, write_allowlist
from mcp_app import personal

pytestmark = pytest.mark.anyio

UID = "6560a1b2c3d4e5f99"
OLD_NOTE = "6560a1b2c3d4e5f71"


class FakeEspo:
    """EspoCRM's REST answers for one person; records what was asked."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str], httpx.Headers]] = []
        self.status: dict[str, int] = {}
        self.no_total: set[str] = set()
        self.unreadable_notes: set[str] = set()
        self.delay: dict[str, float] = {}
        self.rows: dict[str, list[dict[str, Any]]] = {
            "Account": [{"id": "6560a1b2c3d4e5f60", "name": "Holzbau Hirsch", "secretField": "x"}],
            "Contact": [],
            "Opportunity": [{"id": "6560a1b2c3d4e5f61", "name": "Hall", "stage": "Prospecting"}],
            "Note": [
                {"id": "6560a1b2c3d4e5f70", "type": "Post", "post": "met them"},
                {"id": OLD_NOTE, "type": "Post", "post": "old"},
            ],
            "Call": [],
            "Task": [{"id": "6560a1b2c3d4e5f72", "name": "Send offer"}],
        }

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        query = dict(urllib.parse.parse_qsl(request.url.query.decode()))
        self.calls.append((path, query, request.headers))
        for prefix, seconds in self.delay.items():
            if path.startswith(prefix):
                await asyncio.sleep(seconds)
        for prefix, status in self.status.items():
            if path.startswith(prefix):
                return httpx.Response(status, json={})
        if path == "/api/v1/App/user":
            return httpx.Response(200, json={"user": {"id": UID, "userName": "anna"}})
        name = path.removeprefix("/api/v1/")
        if name.startswith("Note/"):
            note = name.removeprefix("Note/")
            if note in self.unreadable_notes:
                return httpx.Response(403, json={})
            return httpx.Response(200, json={"id": note})
        rows = self.rows[name]
        offset, size = int(query.get("offset", 0)), int(query.get("maxSize", 20))
        total = -2 if name in self.no_total else len(rows)
        return httpx.Response(200, json={"total": total, "list": rows[offset : offset + size]})


@pytest.fixture
def espo(harness: Harness) -> FakeEspo:
    fake = FakeEspo()
    harness.espocrm.route(method="GET", path__startswith="/api/v1/").mock(side_effect=fake)
    return fake


def me_token(make_token: Callable[..., str], **overrides: Any) -> str:
    return make_token(azp=ME, **overrides)


async def get(harness: Harness, path: str, token: str | None) -> httpx.Response:
    assert harness.personal is not None
    headers = {"x-papaia-correlation-id": "c0a84e2f-91aa-4b3c-8d7e-6f5a4b3c2d1e"}
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    return await harness.personal.get(path, headers=headers)


def rows_for(harness: Harness, operation: str) -> list[dict[str, Any]]:
    return [r for r in harness.audit if r.get("operation") == operation]


# -- who may call --------------------------------------------------------------


async def test_settings_for_papaia_me_with_one_audit_row(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    answer = await get(harness, personal.SETTINGS_PATH, me_token(make_token))
    assert answer.status_code == 200
    assert answer.json() == {"contract": 1, "module": "espocrm", "groups": {}}
    assert answer.headers["cache-control"] == "no-store"
    rows = rows_for(harness, "me_settings")
    assert [(r["result"], r["azp"], r["effect"]) for r in rows] == [("allowed", ME, "read")]
    assert espo.calls == []


async def test_another_client_of_the_audience_is_refused(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    answer = await get(harness, personal.SUMMARY_PATH, make_token(azp=READER))
    assert (answer.status_code, answer.json()["code"]) == (403, "forbidden")
    assert [r["result"] for r in rows_for(harness, "me_data_summary")] == ["denied"]
    assert espo.calls == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"roles": ["librechat-user"]},
        {"aud": "mcp-paperless"},
        {"typ": "Refresh"},
        {"exp": int(time.time()) - 120},
    ],
)
async def test_the_chain_refuses_before_espocrm(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo, overrides: dict[str, Any]
) -> None:
    answer = await get(harness, personal.SUMMARY_PATH, me_token(make_token, **overrides))
    assert answer.status_code in (401, 403)
    assert answer.headers["content-type"].startswith("application/problem+json")
    assert espo.calls == []
    assert harness.audit, "the chain writes the row of a refusal"


async def test_a_service_account_is_refused(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    answer = await get(harness, personal.SUMMARY_PATH, make_token(service=True))
    assert answer.status_code == 403
    assert espo.calls == []


async def test_papaia_me_needs_the_pairing(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    clients = {k: v for k, v in ALLOWLIST["audiences"][AUDIENCE].items() if k != ME}
    write_allowlist(harness.allowlist_dir, {"version": 1, "audiences": {AUDIENCE: clients}})
    answer = await get(harness, personal.SUMMARY_PATH, me_token(make_token))
    # The chain's answer to a client outside the allow list.
    assert answer.status_code in (401, 403)
    assert espo.calls == []


async def test_no_token_is_unauthorized(harness: Harness, espo: FakeEspo) -> None:
    answer = await get(harness, personal.SUMMARY_PATH, None)
    assert answer.status_code == 401
    assert espo.calls == []


async def test_unknown_routes_and_writes(harness: Harness, make_token: Callable[..., str]) -> None:
    assert harness.personal is not None
    answer = await get(harness, "/api/v1/me/data/notes/erase", me_token(make_token))
    assert (answer.status_code, answer.json()["code"]) == (404, "unknown_operation")
    answer = await harness.personal.post(personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (405, "not_allowed_now")


# -- summary -------------------------------------------------------------------


async def test_summary_counts_the_records_of_the_person(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    token = me_token(make_token)
    answer = await get(harness, personal.SUMMARY_PATH, token)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    counts = {c["id"]: c["count"] for c in body["categories"]}
    assert counts == {
        "accounts": 1,
        "contacts": 0,
        "opportunities": 1,
        "notes": 2,
        "calls": 0,
        "tasks": 1,
    }
    for category in body["categories"]:
        assert set(category["title"]) == {"de", "en"}
        assert category["data_class"] == "personal"
        assert "records" not in category
    lists = {p: q for p, q, _ in espo.calls if p != "/api/v1/App/user"}
    account = lists["/api/v1/Account"]
    assert account["where[0][type]"] == "or"
    assert {account["where[0][value][0][attribute]"], account["where[0][value][1][attribute]"]} == {
        "assignedUserId",
        "createdById",
    }
    assert account["where[0][value][0][value]"] == UID
    note = lists["/api/v1/Note"]
    assert (note["where[0][attribute]"], note["where[0][value]"]) == ("createdById", UID)
    assert (note["where[1][attribute]"], note["where[1][value]"]) == ("type", "Post")
    for _, _, headers in espo.calls:
        assert headers["x-oidc-token"] == token
        assert "authorization" not in headers
    assert [r["result"] for r in rows_for(harness, "me_data_summary")] == ["allowed"]


async def test_summary_leaves_out_what_it_cannot_tell(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    espo.status["/api/v1/Opportunity"] = 403
    espo.no_total |= {"Task", "Contact"}
    espo.rows["Contact"] = [{"id": f"{i:017x}"} for i in range(personal.PAGE)]
    body = (await get(harness, personal.SUMMARY_PATH, me_token(make_token))).json()
    counts = {c["id"]: c["count"] for c in body["categories"]}
    assert "opportunities" not in counts
    assert "contacts" not in counts, "a full page gives no exact number"
    assert counts["tasks"] == 1


async def test_summary_keeps_within_the_deadline(
    harness: Harness,
    make_token: Callable[..., str],
    espo: FakeEspo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(personal, "SUMMARY_DEADLINE", 0.2)
    espo.delay["/api/v1/Call"] = 1.0
    started = time.monotonic()
    answer = await get(harness, personal.SUMMARY_PATH, me_token(make_token))
    assert time.monotonic() - started < 0.8
    ids = [c["id"] for c in answer.json()["categories"]]
    assert "calls" not in ids
    assert "accounts" in ids


def test_the_request_limit_never_ends_the_summary_before_its_deadline() -> None:
    # A request that times out reads as "EspoCRM unreachable" and fails the whole summary;
    # the deadline leaves only the slow category out.
    assert personal.SUMMARY_REQUEST_TIMEOUT > personal.SUMMARY_DEADLINE


async def test_summary_is_unreachable_when_espocrm_never_names_the_user(
    harness: Harness,
    make_token: Callable[..., str],
    espo: FakeEspo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(personal, "SUMMARY_DEADLINE", 0.2)
    espo.delay["/api/v1/App/user"] = 1.0
    started = time.monotonic()
    answer = await get(harness, personal.SUMMARY_PATH, me_token(make_token))
    assert time.monotonic() - started < 0.8
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")


async def test_espocrm_not_admitting_the_person_is_remembered(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    espo.status["/api/v1/App/user"] = 401
    token = me_token(make_token)
    answer = await get(harness, personal.SUMMARY_PATH, token)
    assert (answer.status_code, answer.json()["code"]) == (403, "forbidden")
    calls = len(espo.calls)
    answer = await get(harness, personal.SUMMARY_PATH, token)
    assert answer.status_code == 403
    assert len(espo.calls) == calls, "no second sign-in attempt at EspoCRM"


async def test_espocrm_failing_answers_502(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    espo.status["/api/v1/Call"] = 500
    answer = await get(harness, personal.SUMMARY_PATH, me_token(make_token))
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")
    assert [r["result"] for r in rows_for(harness, "me_data_summary")] == ["error"]


# -- export --------------------------------------------------------------------


@pytest.mark.parametrize("auth_time", ["old", None])
async def test_export_needs_a_fresh_sign_in(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo, auth_time: str | None
) -> None:
    value = int(time.time()) - 301 if auth_time else None
    answer = await get(harness, personal.EXPORT_PATH, me_token(make_token, auth_time=value))
    body = answer.json()
    assert (answer.status_code, body["code"], body["max_age"]) == (403, "step_up_required", 300)
    assert espo.calls == []
    assert [r["result"] for r in rows_for(harness, "me_data_export")] == ["denied"]


async def test_export_holds_the_selected_fields_of_readable_records(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    espo.unreadable_notes.add(OLD_NOTE)
    answer = await get(harness, personal.EXPORT_PATH, me_token(make_token))
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["format"] == "espocrm.me-export/1"
    assert body["user"] == {"id": UID, "user_name": "anna"}
    accounts = body["categories"]["accounts"]
    assert accounts["records"][0]["name"] == "Holzbau Hirsch"
    assert "secretField" not in accounts["records"][0]
    notes = body["categories"]["notes"]
    assert [n["id"] for n in notes["records"]] == ["6560a1b2c3d4e5f70"]
    assert (notes["count"], notes["truncated"]) == (1, False)
    rows = rows_for(harness, "me_data_export")
    assert [(r["result"], r["data_class"]) for r in rows] == [("allowed", "personal")]


async def test_export_marks_no_access_and_a_cut_list(
    harness: Harness,
    make_token: Callable[..., str],
    espo: FakeEspo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(personal, "EXPORT_LIMIT", 3)
    espo.status["/api/v1/Call"] = 403
    espo.rows["Task"] = [{"id": f"{i:017x}", "name": "t"} for i in range(5)]
    body = (await get(harness, personal.EXPORT_PATH, me_token(make_token))).json()
    assert body["categories"]["calls"]["access"] is False
    tasks = body["categories"]["tasks"]
    assert (len(tasks["records"]), tasks["count"], tasks["truncated"]) == (3, 5, True)


async def test_export_pages_through_espocrm(
    harness: Harness, make_token: Callable[..., str], espo: FakeEspo
) -> None:
    espo.rows["Contact"] = [{"id": f"{i:017x}", "name": "c"} for i in range(450)]
    body = (await get(harness, personal.EXPORT_PATH, me_token(make_token))).json()
    contacts = body["categories"]["contacts"]
    assert (len(contacts["records"]), contacts["truncated"]) == (450, False)
    offsets = [q["offset"] for p, q, _ in espo.calls if p == "/api/v1/Contact"]
    assert offsets == ["0", "200", "400"]


# -- settings and TLS ----------------------------------------------------------


def test_the_listener_port_must_differ(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="ME_PORT"):
        settings_for(tmp_path, me_tls_dir=str(tmp_path), me_port=8000, mcp_port=8000)
    assert settings_for(tmp_path, me_tls_dir="").me_tls_dir is None


def _certificate(folder: Path, generation: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "espocrm-mcp")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("espocrm-mcp")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (folder / "tls.crt").write_bytes(pem)
    (folder / "tls.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (folder / "generation").write_text(generation, encoding="utf-8")
    return pem


async def _handshake(port: int, trusted: bytes) -> bool:
    client = ssl.create_default_context(cadata=trusted.decode())
    try:
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client, server_hostname="espocrm-mcp"
        )
    except ssl.SSLError:
        return False
    writer.close()
    return True


async def test_a_renewed_certificate_serves_new_connections(tmp_path: Path) -> None:
    first = _certificate(tmp_path, "1")
    certificate = personal.Certificate(tmp_path)
    assert certificate.ready
    server = await asyncio.start_server(
        lambda _r, w: w.close(), "127.0.0.1", 0, ssl=certificate.context()
    )
    port = server.sockets[0].getsockname()[1]
    try:
        assert await _handshake(port, first)
        second = _certificate(tmp_path, "2")
        assert certificate.reload()
        assert await _handshake(port, second)
        assert not await _handshake(port, first)
    finally:
        server.close()


def test_missing_files_are_not_ready(tmp_path: Path) -> None:
    assert not personal.Certificate(tmp_path).ready
