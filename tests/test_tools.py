"""The tools against a mocked EspoCRM: mapping, refusals, audit rows, no leaks."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
import pytest
from papaia_kit.audit import validate_event
from papaia_kit.authz import IdentityKind, Principal
from papaia_kit.errors import parse_envelope

from auth.refusals import RefusalCache
from conftest import (
    ACCOUNT_ID,
    AUDIENCE,
    CONTACT_ID,
    PERSON_SUB,
    RELAY,
    Harness,
    envelope,
    settings_for,
    structured,
)
from espocrm.client import EspoClient
from mcp_app import tools

pytestmark = pytest.mark.anyio

NOTE_ID = "6560a1b2c3d4e5f6a"
CALL_ID = "6560a1b2c3d4e5f6b"
TASK_ID = "6560a1b2c3d4e5f6c"
OPP_ID = "6560a1b2c3d4e5f6d"


def _query(route: Any) -> list[tuple[str, str]]:
    return parse_qsl(route.calls.last.request.url.query.decode(), keep_blank_values=True)


async def test_espocrm_403_is_forbidden_or_not_found(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(403)
    message = await harness.call("get_account", {"id": ACCOUNT_ID}, token=make_token(), cid="c-403")
    body = envelope(message)
    assert parse_envelope(body).error_class.value == "forbidden_or_not_found"
    assert body["correlation_id"] == "c-403"
    # A refusal after the chain is an audit event, without any content.
    (row,) = harness.audit
    assert row["result"] == "denied"
    assert row["error_code"] == "PK-ACCESS-001"
    assert row["object_ref"] == {"type": "account", "id": ACCOUNT_ID}
    validate_event({**row, "source_seq": 1})


async def test_espocrm_404_looks_like_403(harness: Harness, make_token: Callable[..., str]) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(404)
    message = await harness.call("get_account", {"id": ACCOUNT_ID}, token=make_token())
    assert envelope(message)["code"] == "PK-ACCESS-001"


async def test_espocrm_down_is_upstream_unavailable(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get("/api/v1/Account").mock(side_effect=httpx.ConnectError("refused"))
    message = await harness.call("find_account", {"q": "x"}, token=make_token())
    assert envelope(message)["class"] == "upstream_unavailable"
    harness.espocrm.get("/api/v1/Contact").respond(500, text="<html>boom</html>")
    message = await harness.call("find_contact", {"q": "x"}, token=make_token())
    assert envelope(message)["class"] == "upstream_unavailable"


async def test_unknown_user_is_remembered(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.get("/api/v1/Account").respond(401)
    token = make_token()
    for _ in range(3):
        message = await harness.call("find_account", {"q": "x"}, token=token)
        assert envelope(message)["class"] == "forbidden_or_not_found"
    # Only the first call reached EspoCRM; the next ones were refused here.
    assert route.call_count == 1
    assert [row["result"] for row in harness.audit] == ["denied"] * 3
    assert {row["sub"] for row in harness.audit} == {PERSON_SUB}
    # Another subject still reaches EspoCRM.
    other = make_token(sub="7a1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f")
    await harness.call("find_account", {"q": "x"}, token=other)
    assert route.call_count == 2


def test_refusal_cache_forgets_after_its_time() -> None:
    now = [100.0]
    cache = RefusalCache(60.0, clock=lambda: now[0], max_entries=2)
    cache.remember("a")
    assert cache.refused("a")
    now[0] += 59.9
    assert cache.refused("a")
    now[0] += 0.2
    assert not cache.refused("a")
    for sub in ("a", "b", "c"):
        cache.remember(sub)
    assert not cache.refused("a") and cache.refused("b") and cache.refused("c")


async def test_find_account_mapping(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.get("/api/v1/Account").respond(
        json={
            "total": 12,
            "list": [
                {
                    "id": ACCOUNT_ID,
                    "name": "Muster GmbH",
                    "type": "Customer",
                    "website": "muster.example",
                    "billingAddressCity": "Passau",
                    "description": "not part of the answer",
                }
            ],
        }
    )
    result = structured(
        await harness.call("find_account", {"q": "Muster", "limit": 5}, token=make_token())
    )
    assert result == {
        "count": 12,
        "accounts": [
            {
                "id": ACCOUNT_ID,
                "name": "Muster GmbH",
                "type": "Customer",
                "website": "muster.example",
                "city": "Passau",
            }
        ],
    }
    query = dict(_query(route))
    assert query["textFilter"] == "Muster"
    assert query["maxSize"] == "5"
    assert query["select"] == "id,name,type,website,billingAddressCity"


async def test_get_account_mapping(harness: Harness, make_token: Callable[..., str]) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(
        json={
            "id": ACCOUNT_ID,
            "name": "Muster GmbH",
            "type": "Customer",
            "industry": "Manufacturing",
            "website": "muster.example",
            "phoneNumber": "+49 851 0000",
            "emailAddress": "info@muster.example",
            "billingAddressCity": "Passau",
            "billingAddressCountry": "Germany",
            "description": "Long-standing customer",
            "assignedUserName": "Anna Admin",
            "teamsNames": {"t2": "Sales", "t1": "Board"},
            "createdById": "1",
        }
    )
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}/contacts").respond(
        json={
            "total": 1,
            "list": [
                {
                    "id": CONTACT_ID,
                    "name": "Max Muster",
                    "title": None,
                    "accountRole": "CEO",
                    "emailAddress": "max@muster.example",
                    "phoneNumber": None,
                }
            ],
        }
    )
    opps = harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}/opportunities").respond(
        json={
            "total": 1,
            "list": [
                {
                    "id": OPP_ID,
                    "name": "Hall 3",
                    "stage": "Proposal",
                    "amount": 125000,
                    "closeDate": "2027-01-31",
                }
            ],
        }
    )
    result = structured(await harness.call("get_account", {"id": ACCOUNT_ID}, token=make_token()))
    assert result == {
        "id": ACCOUNT_ID,
        "name": "Muster GmbH",
        "type": "Customer",
        "industry": "Manufacturing",
        "website": "muster.example",
        "phone": "+49 851 0000",
        "email": "info@muster.example",
        "city": "Passau",
        "country": "Germany",
        "description": "Long-standing customer",
        "assigned_user": "Anna Admin",
        "teams": ["Board", "Sales"],
        "contacts": [
            {
                "id": CONTACT_ID,
                "name": "Max Muster",
                "title": "CEO",
                "email": "max@muster.example",
                "phone": None,
            }
        ],
        "open_opportunities": [
            {
                "id": OPP_ID,
                "name": "Hall 3",
                "stage": "Proposal",
                "amount": 125000,
                "close_date": "2027-01-31",
            }
        ],
        "link": f"https://crm.example.test/#Account/view/{ACCOUNT_ID}",
    }
    query = _query(opps)
    assert ("where[0][type]", "notIn") in query
    assert ("where[0][value][]", "Closed Won") in query
    assert ("where[0][value][]", "Closed Lost") in query


async def test_get_account_without_contact_rights(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(
        json={"id": ACCOUNT_ID, "name": "Muster GmbH"}
    )
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}/contacts").respond(403)
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}/opportunities").respond(403)
    result = structured(await harness.call("get_account", {"id": ACCOUNT_ID}, token=make_token()))
    assert result["contacts"] == [] and result["open_opportunities"] == []
    assert result["teams"] == [] and result["type"] is None


async def test_find_contact_mapping(harness: Harness, make_token: Callable[..., str]) -> None:
    harness.espocrm.get("/api/v1/Contact").respond(
        json={
            "total": -1,
            "list": [
                {
                    "id": CONTACT_ID,
                    "name": "Max Muster",
                    "accountId": ACCOUNT_ID,
                    "accountName": "Muster GmbH",
                    "emailAddress": "max@muster.example",
                    "phoneNumber": "+49 851 1",
                }
            ],
        }
    )
    result = structured(await harness.call("find_contact", {"q": "Max"}, token=make_token()))
    assert result == {
        "count": 1,
        "contacts": [
            {
                "id": CONTACT_ID,
                "name": "Max Muster",
                "account_id": ACCOUNT_ID,
                "account_name": "Muster GmbH",
                "email": "max@muster.example",
                "phone": "+49 851 1",
            }
        ],
    }


async def test_list_activities_merges_all_kinds(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    base = f"/api/v1/Account/{ACCOUNT_ID}"
    harness.espocrm.get(base).respond(json={"id": ACCOUNT_ID})
    harness.espocrm.get(f"/api/v1/Activities/Account/{ACCOUNT_ID}/activities").respond(
        json={
            "total": 1,
            "list": [
                {
                    "id": "6560a1b2c3d4e5f71",
                    "name": "Kick-off",
                    "_scope": "Meeting",
                    "dateStart": "2027-01-10 09:00:00",
                    "assignedUserName": "Anna Admin",
                }
            ],
        }
    )
    harness.espocrm.get(f"/api/v1/Activities/Account/{ACCOUNT_ID}/history").respond(
        json={
            "total": 2,
            "list": [
                {
                    "id": "6560a1b2c3d4e5f72",
                    "name": "Follow-up",
                    "_scope": "Call",
                    "dateStart": "2026-12-01 10:30:00",
                    "assignedUserName": "Ben Sales",
                },
                {
                    "id": "6560a1b2c3d4e5f73",
                    "name": "Offer sent",
                    "_scope": "Email",
                    "dateStart": "2026-11-20 08:00:00",
                    "createdByName": "Anna Admin",
                },
            ],
        }
    )
    harness.espocrm.get(f"{base}/tasks").respond(
        json={
            "list": [
                {
                    "id": "6560a1b2c3d4e5f74",
                    "name": "Prepare contract",
                    "dateEndDate": "2026-12-20",
                    "assignedUserName": "Ben Sales",
                }
            ]
        }
    )
    harness.espocrm.get(f"{base}/posts").respond(
        json={
            "list": [
                {
                    "id": "6560a1b2c3d4e5f75",
                    "post": "Called back about delivery dates\nsecond line",
                    "createdAt": "2026-12-05 12:00:00",
                    "createdByName": "Anna Admin",
                }
            ]
        }
    )
    result = structured(
        await harness.call("list_activities", {"account_id": ACCOUNT_ID}, token=make_token())
    )
    assert [(i["type"], i["date"]) for i in result["items"]] == [
        ("meeting", "2027-01-10T09:00:00Z"),
        ("task", "2026-12-20"),
        ("note", "2026-12-05T12:00:00Z"),
        ("call", "2026-12-01T10:30:00Z"),
        ("email", "2026-11-20T08:00:00Z"),
    ]
    note = result["items"][2]
    assert note["title"] == "Called back about delivery dates"
    assert note["by"] == "Anna Admin"
    limited = structured(
        await harness.call(
            "list_activities", {"account_id": ACCOUNT_ID, "limit": 2}, token=make_token()
        )
    )
    assert len(limited["items"]) == 2


async def test_list_activities_of_a_hidden_account(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(403)
    message = await harness.call("list_activities", {"account_id": ACCOUNT_ID}, token=make_token())
    assert envelope(message)["class"] == "forbidden_or_not_found"


async def test_list_opportunities(harness: Harness, make_token: Callable[..., str]) -> None:
    row = {
        "id": OPP_ID,
        "name": "Hall 3",
        "accountId": ACCOUNT_ID,
        "stage": "Closed Won",
        "amount": 99.5,
        "amountCurrency": "EUR",
        "closeDate": "2026-10-01",
    }
    everything = harness.espocrm.get("/api/v1/Opportunity").respond(
        json={"total": 1, "list": [row]}
    )
    result = structured(
        await harness.call("list_opportunities", {"open_only": False}, token=make_token())
    )
    assert result["opportunities"] == [
        {
            "id": OPP_ID,
            "name": "Hall 3",
            "account_id": ACCOUNT_ID,
            "stage": "Closed Won",
            "amount": 99.5,
            "currency": "EUR",
            "close_date": "2026-10-01",
        }
    ]
    assert not any(key.startswith("where") for key, _ in _query(everything))
    by_account = harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}/opportunities").respond(
        json={"total": 0, "list": []}
    )
    result = structured(
        await harness.call("list_opportunities", {"account_id": ACCOUNT_ID}, token=make_token())
    )
    assert result == {"count": 0, "opportunities": []}
    assert ("where[0][type]", "notIn") in _query(by_account)


async def test_add_note_writes_and_audits(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.post("/api/v1/Note").respond(json={"id": NOTE_ID, "post": "x"})
    args = {"parent_type": "Contact", "parent_id": CONTACT_ID, "text": "Asked for a quote"}
    result = structured(await harness.call("add_note", args, token=make_token(), cid="c-note"))
    assert result == {"id": NOTE_ID, "parent_type": "Contact", "parent_id": CONTACT_ID}
    assert json.loads(route.calls.last.request.content) == {
        "type": "Post",
        "post": "Asked for a quote",
        "parentType": "Contact",
        "parentId": CONTACT_ID,
    }
    (row,) = harness.audit
    assert row["result"] == "allowed"
    assert (row["catalog_id"], row["operation"], row["effect"]) == (
        "espocrm.crm",
        "add_note",
        "write",
    )
    assert row["role"] == "server" and row["event"] == "operation"
    assert row["correlation_id"] == "c-note"
    assert row["object_ref"] == {"type": "note", "id": NOTE_ID}
    assert isinstance(row["token_iat"], int) and row["token_remaining_s"] > 0
    validate_event({**row, "source_seq": 1})
    assert "Asked for a quote" not in json.dumps(row)


async def test_log_call_body(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.post("/api/v1/Call").respond(json={"id": CALL_ID})
    args = {
        "account_id": ACCOUNT_ID,
        "subject": "Delivery dates",
        "date_start": "2026-12-01T10:30:00+01:00",
        "duration_minutes": 20,
        "direction": "Inbound",
        "description": "Customer asked about week 2",
    }
    result = structured(await harness.call("log_call", args, token=make_token()))
    assert result == {"id": CALL_ID}
    assert json.loads(route.calls.last.request.content) == {
        "name": "Delivery dates",
        "dateStart": "2026-12-01 09:30:00",
        "dateEnd": "2026-12-01 09:50:00",
        "direction": "Inbound",
        "status": "Held",
        "parentType": "Account",
        "parentId": ACCOUNT_ID,
        "description": "Customer asked about week 2",
    }
    (row,) = harness.audit
    assert row["object_ref"] == {"type": "call", "id": CALL_ID}


async def test_log_call_in_the_future_is_planned(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    route = harness.espocrm.post("/api/v1/Call").respond(json={"id": CALL_ID})
    args = {"account_id": ACCOUNT_ID, "subject": "Review", "date_start": "2099-01-01T08:00:00Z"}
    structured(await harness.call("log_call", args, token=make_token()))
    body = json.loads(route.calls.last.request.content)
    assert body["status"] == "Planned"
    assert body["direction"] == "Outbound"
    assert body["dateEnd"] == "2099-01-01 08:15:00"


async def test_create_task_body(harness: Harness, make_token: Callable[..., str]) -> None:
    route = harness.espocrm.post("/api/v1/Task").respond(json={"id": TASK_ID})
    args = {
        "parent_type": "Opportunity",
        "parent_id": OPP_ID,
        "name": "Send revised offer",
        "due_date": "2026-12-20",
    }
    result = structured(await harness.call("create_task", args, token=make_token()))
    assert result == {"id": TASK_ID}
    assert json.loads(route.calls.last.request.content) == {
        "name": "Send revised offer",
        "parentType": "Opportunity",
        "parentId": OPP_ID,
        "dateEndDate": "2026-12-20",
        "dateEnd": "2026-12-21 00:00:00",
    }


async def test_write_refused_by_espocrm_is_audited(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.post("/api/v1/Task").respond(403)
    args = {"parent_type": "Account", "parent_id": ACCOUNT_ID, "name": "x"}
    message = await harness.call("create_task", args, token=make_token())
    assert envelope(message)["class"] == "forbidden_or_not_found"
    (row,) = harness.audit
    assert (row["result"], row["error_code"], row["operation"]) == (
        "denied",
        "PK-ACCESS-001",
        "create_task",
    )


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("find_account", {"q": "x", "unknown": 1}),
        ("find_account", {"q": ""}),
        ("find_account", {"q": "x", "limit": 51}),
        ("get_account", {"id": "../../App/user"}),
        ("get_account", {"id": ACCOUNT_ID + "\n"}),
        ("add_note", {"parent_type": "User", "parent_id": ACCOUNT_ID, "text": "x"}),
        ("add_note", {"parent_type": "Account", "parent_id": ACCOUNT_ID, "text": "x" * 5001}),
        ("log_call", {"account_id": ACCOUNT_ID, "subject": "x", "date_start": "tomorrow"}),
        ("log_call", {"account_id": ACCOUNT_ID, "subject": "x", "date_start": "2026-12-01T10:00"}),
        (
            "create_task",
            {"parent_type": "Case", "parent_id": ACCOUNT_ID, "name": "x", "due_date": "2026-13-45"},
        ),
        ("check_access", {"resources": [], "right": "read"}),
        ("check_access", {"resources": [{"type": "user", "id": ACCOUNT_ID}], "right": "read"}),
    ],
)
async def test_invalid_input_never_reaches_espocrm(
    harness: Harness, make_token: Callable[..., str], name: str, arguments: dict[str, Any]
) -> None:
    message = await harness.call(name, arguments, token=make_token(), cid="c-input")
    body = envelope(message)
    assert body["class"] == "invalid_input"
    assert body["correlation_id"] == "c-input"
    assert message["error"]["code"] == -32602
    assert not any(route.called for route in harness.espocrm.routes)
    assert harness.espocrm.calls.call_count == 0


async def test_undeclared_tool_is_a_contract_mismatch(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    message = await harness.call("delete_everything", {}, token=make_token())
    assert envelope(message)["class"] == "contract_mismatch"


async def test_no_token_payload_or_search_text_in_logs(
    harness: Harness,
    make_token: Callable[..., str],
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    token = make_token()
    secret_query = "Geheimsuche-4711"
    secret_note = "Vertrauliche Notiz 0815"
    harness.espocrm.get("/api/v1/Account").respond(
        json={"total": 0, "list": [], "token": "espo-session-token-should-never-show"}
    )
    harness.espocrm.post("/api/v1/Note").respond(json={"id": NOTE_ID})
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(403)
    harness.espocrm.get("/api/v1/Contact").respond(401)
    await harness.call("find_account", {"q": secret_query}, token=token)
    args = {"parent_type": "Account", "parent_id": ACCOUNT_ID, "text": secret_note}
    await harness.call("add_note", args, token=token)
    await harness.call("get_account", {"id": ACCOUNT_ID}, token=token)
    await harness.call("find_contact", {"q": secret_query}, token=token)
    await harness.call("find_account", {"q": secret_query, "bad": secret_note}, token=token)
    await harness.rpc("tools/list", token=make_token(azp="papaia-kit-testclient"))
    await harness.rpc("tools/list", token=token + "x")
    captured = capsys.readouterr()
    logged = caplog.text + captured.out + captured.err
    audit = json.dumps(harness.audit)
    for secret in (token, token.split(".")[1], secret_query, secret_note, "espo-session-token"):
        assert secret not in logged
        assert secret not in audit
    assert "eyJ" not in audit


async def test_a_write_cut_off_mid_call_still_leaves_its_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EspoCRM may have written when the call is cancelled: the row is owed."""
    principal = Principal(
        sub=PERSON_SUB,
        person_id=PERSON_SUB,
        identity_kind=IdentityKind.PERSON,
        azp=RELAY,
        audience=AUDIENCE,
        roles=frozenset({"espocrm-user"}),
        issued_at=1,
        expires_at=301,
        origin_azp=RELAY,
        origin_source="azp",
        origin_asserted_by=None,
        correlation_id="c-cut",
        auth_time=1,
        checked_at=2,
    )
    monkeypatch.setattr(tools, "_caller", lambda: (principal, "token"))
    audit: list[dict[str, Any]] = []
    runner = tools.Runner(
        settings_for(tmp_path), audit=audit.append, refusals=RefusalCache(60.0), transport=None
    )
    started = asyncio.Event()

    async def stuck(_client: EspoClient) -> dict[str, Any]:
        started.set()
        await asyncio.sleep(30)
        return {}

    call = asyncio.create_task(runner.run("add_note", stuck))
    await started.wait()
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    assert [(r["operation"], r["result"], r["correlation_id"]) for r in audit] == [
        ("add_note", "error", "c-cut")
    ]
