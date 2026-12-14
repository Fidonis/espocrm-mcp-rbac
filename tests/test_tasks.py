"""The task routes of "Meine Aufgaben": the person's open CRM tasks, who may read them."""

from __future__ import annotations

import urllib.parse
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from papaia_kit.tasks import check_summary, check_task_list

from conftest import (
    ALLOWLIST_CLIENTS,
    AUDIENCE,
    ME,
    READER,
    Harness,
    Keys,
    open_harness,
)
from mcp_app import personal, tasks

pytestmark = pytest.mark.anyio

STUDIO = "papaia-studio-gateway"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
TASK_1 = "6560a1b2c3d4e5f80"
TASK_2 = "6560a1b2c3d4e5f81"
TASK_3 = "6560a1b2c3d4e5f82"
CID = "c0a84e2f-91aa-4b3c-8d7e-6f5a4b3c2d1e"


def _row(task_id: str, **fields: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": task_id,
        "name": "Send offer",
        "status": "Not Started",
        "dateEnd": None,
        "dateEndDate": None,
        "createdAt": "2026-12-01 08:00:00",
        "modifiedAt": "2026-12-01 08:00:00",
        "parentType": "Account",
        "parentName": "Holzbau Hirsch",
    }
    row.update(fields)
    return row


class FakeTasks:
    """EspoCRM's Task list for one person; records what was asked."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[tuple[str, str]], httpx.Headers]] = []
        self.status: int | None = None
        self.total: int | None = None
        self.rows: list[dict[str, Any]] = [
            _row(TASK_1, dateEnd="2026-12-13 16:00:00"),  # overdue
            _row(TASK_2, name="Call back", dateEndDate="2026-12-20", parentName=None),
            _row(TASK_3, name="Check contract", dateEndDate="2026-12-10", status="Deferred"),
        ]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        query = urllib.parse.parse_qsl(request.url.query.decode())
        self.calls.append((request.url.path, query, request.headers))
        if self.status is not None:
            return httpx.Response(self.status, json={})
        params = dict(query)
        offset, size = int(params.get("offset", 0)), int(params.get("maxSize", 20))
        total = len(self.rows) if self.total is None else self.total
        return httpx.Response(200, json={"total": total, "list": self.rows[offset : offset + size]})


@pytest.fixture
def espo(harness: Harness) -> FakeTasks:
    fake = FakeTasks()
    harness.espocrm.route(method="GET", path="/api/v1/Task").mock(side_effect=fake)
    return fake


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch: pytest.MonkeyPatch) -> None:
    original = tasks.TaskRoutes.__init__

    def init(self: tasks.TaskRoutes, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("now", lambda: NOW)
        original(self, *args, **kwargs)

    monkeypatch.setattr(tasks.TaskRoutes, "__init__", init)


async def get(harness: Harness, path: str, token: str | None) -> httpx.Response:
    headers = {"x-papaia-correlation-id": CID}
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    return await harness.client.get(path, headers=headers)


def rows_for(harness: Harness, operation: str) -> list[dict[str, Any]]:
    return [r for r in harness.audit if r.get("operation") == operation]


# -- the list and the counts ---------------------------------------------------


async def test_list_holds_the_open_tasks_in_the_item_format(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    token = make_token(azp=ME)
    answer = await get(harness, tasks.TASKS_PATH, token)
    assert answer.status_code == 200, answer.text
    assert answer.headers["cache-control"] == "no-store"
    body = answer.json()
    items = check_task_list(body, source="espocrm")  # the kit's own reader
    assert [dict(i) for i in items] == [
        {
            "format": "papaia.task-item/1",
            "id": f"espocrm:task:{TASK_1}",
            "source": "espocrm",
            "kind": "crm_task",
            "title": {"de": "Send offer", "en": "Send offer"},
            "href": "/",
            "due_at": "2026-12-13T16:00:00Z",
            "created_at": "2026-12-01T08:00:00Z",
            "subject": "Holzbau Hirsch",
            "ref": {"task_id": TASK_1},
        },
        {
            "format": "papaia.task-item/1",
            "id": f"espocrm:task:{TASK_2}",
            "source": "espocrm",
            "kind": "crm_task",
            "title": {"de": "Call back", "en": "Call back"},
            "href": "/",
            "due_at": "2026-12-20T00:00:00Z",
            "created_at": "2026-12-01T08:00:00Z",
            "subject": None,
            "ref": {"task_id": TASK_2},
        },
        {
            "format": "papaia.task-item/1",
            "id": f"espocrm:task:{TASK_3}",
            "source": "espocrm",
            "kind": "crm_task",
            "title": {"de": "Check contract", "en": "Check contract"},
            "href": "/",
            "due_at": "2026-12-10T00:00:00Z",
            "created_at": "2026-12-01T08:00:00Z",
            "subject": "Holzbau Hirsch",
            "ref": {"task_id": TASK_3},
        },
    ]
    # EspoCRM is asked as the person, for the person's open tasks only.
    [(path, query, headers)] = espo.calls
    assert path == "/api/v1/Task"
    assert ("boolFilterList[]", "onlyMy") in query
    assert ("where[0][type]", "notIn") in query
    assert ("where[0][attribute]", "status") in query
    assert [v for k, v in query if k == "where[0][value][]"] == ["Completed", "Canceled"]
    assert headers["x-oidc-token"] == token
    assert headers["x-papaia-correlation-id"] == CID
    rows = rows_for(harness, "list_tasks")
    assert [(r["result"], r["azp"], r["data_class"]) for r in rows] == [("allowed", ME, "personal")]


async def test_summary_counts_open_and_overdue_with_a_revision(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    token = make_token(azp=ME)
    first = await get(harness, tasks.SUMMARY_PATH, token)
    assert first.status_code == 200, first.text
    summary = check_summary(first.json())
    # Overdue: the timed task of yesterday and the all-day task of 10 Dec.
    assert (summary.open, summary.overdue) == (3, 2)
    again = check_summary((await get(harness, tasks.SUMMARY_PATH, token)).json())
    assert again.revision == summary.revision
    espo.rows[1]["name"] = "Call back today"
    changed = check_summary((await get(harness, tasks.SUMMARY_PATH, token)).json())
    assert changed.revision != summary.revision
    espo.rows.pop()
    fewer = check_summary((await get(harness, tasks.SUMMARY_PATH, token)).json())
    assert (fewer.open, fewer.overdue) == (2, 1)
    assert [r["data_class"] for r in rows_for(harness, "list_tasks_summary")] == ["internal"] * 4


async def test_titles_and_subjects_are_one_line_of_at_most_200_characters(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    espo.rows = [
        _row(TASK_1, name="Line one\nline\ttwo\x7f", parentName="A" * 300),
        _row(TASK_2, name="x" * 250),
        _row(TASK_3, name=" \n ", dateEnd="not a date", createdAt=None),
    ]
    body = (await get(harness, tasks.TASKS_PATH, make_token(azp=ME))).json()
    items = check_task_list(body, source="espocrm")
    assert items[0]["title"]["de"] == "Line one line two"
    assert items[0]["subject"] == "A" * 200
    assert items[1]["title"]["en"] == "x" * 200
    assert dict(items[2]["title"]) == {"de": "Aufgabe ohne Titel", "en": "Untitled task"}
    assert (items[2]["due_at"], items[2]["created_at"]) == (None, None)


async def test_pages_are_read_up_to_2000_tasks(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    espo.rows = [_row(f"6560a1b2c3d{n:06x}") for n in range(2100)]
    body = (await get(harness, tasks.TASKS_PATH, make_token(azp=ME))).json()
    assert len(check_task_list(body, source="espocrm")) == 2000
    assert len(espo.calls) == 10
    assert [dict(q)["offset"] for _p, q, _h in espo.calls] == [str(200 * n) for n in range(10)]
    summary = check_summary((await get(harness, tasks.SUMMARY_PATH, make_token(azp=ME))).json())
    assert summary.open == 2100


async def test_an_uncounted_list_counts_what_was_read(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    espo.total = -2  # EspoCRM's count switched off
    summary = check_summary((await get(harness, tasks.SUMMARY_PATH, make_token(azp=ME))).json())
    assert summary.open == 3


# -- who may call --------------------------------------------------------------


async def test_another_client_of_the_audience_is_refused(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    answer = await get(harness, tasks.TASKS_PATH, make_token(azp=READER))
    assert (answer.status_code, answer.json()["code"]) == (403, "forbidden")
    assert [r["result"] for r in rows_for(harness, "list_tasks")] == ["denied"]
    assert espo.calls == []


async def test_a_service_account_and_a_missing_token_are_refused_by_the_chain(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    service = await get(harness, tasks.TASKS_PATH, make_token(service=True))
    assert service.status_code == 403
    missing = await get(harness, tasks.SUMMARY_PATH, None)
    assert missing.status_code == 401
    no_role = await get(harness, tasks.TASKS_PATH, make_token(azp=ME, roles=[]))
    assert no_role.status_code == 403
    assert espo.calls == []


async def test_only_get_is_answered(
    harness: Harness, make_token: Callable[..., str], espo: FakeTasks
) -> None:
    answer = await harness.client.post(
        tasks.TASKS_PATH, headers={"authorization": f"Bearer {make_token(azp=ME)}"}
    )
    assert answer.status_code == 405
    assert espo.calls == []


@pytest.mark.parametrize(
    ("status", "expected"),
    [(401, (403, "forbidden")), (403, (403, "forbidden")), (500, (502, "unreachable"))],
)
async def test_espocrm_refusals_and_failures(
    harness: Harness,
    make_token: Callable[..., str],
    espo: FakeTasks,
    status: int,
    expected: tuple[int, str],
) -> None:
    espo.status = status
    answer = await get(harness, tasks.TASKS_PATH, make_token(azp=ME))
    assert (answer.status_code, answer.json()["code"]) == expected
    assert [r["result"] for r in rows_for(harness, "list_tasks")] == [
        "denied" if expected[0] == 403 else "error"
    ]
    if status == 401:
        # The subject is remembered: EspoCRM is not asked again for a while.
        await get(harness, tasks.TASKS_PATH, make_token(azp=ME))
        assert len(espo.calls) == 1


async def test_a_slow_espocrm_is_unreachable(
    harness: Harness,
    make_token: Callable[..., str],
    espo: FakeTasks,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tasks, "DEADLINE", 0.0)
    answer = await get(harness, tasks.TASKS_PATH, make_token(azp=ME))
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")


@pytest.fixture
async def with_studio(tmp_path: Path, keys: Keys) -> AsyncIterator[Harness]:
    """Studio's gateway admitted to the task routes, nothing else."""
    clients = {**ALLOWLIST_CLIENTS, STUDIO: ["read"]}
    allowlist = {"version": 1, "audiences": {AUDIENCE: clients}}
    async with open_harness(
        tmp_path, keys, allowlist=allowlist, task_clients=f"{ME}, {STUDIO}"
    ) as opened:
        opened.espocrm.route(method="GET", path="/api/v1/Task").mock(side_effect=FakeTasks())
        yield opened


async def test_a_task_client_reads_no_other_route_of_the_audience(
    with_studio: Harness, make_token: Callable[..., str]
) -> None:
    token = make_token(azp=STUDIO)
    listed = await get(with_studio, tasks.TASKS_PATH, token)
    assert listed.status_code == 200, listed.text
    assert len(check_task_list(listed.json(), source="espocrm")) == 3
    assert (await get(with_studio, tasks.SUMMARY_PATH, token)).status_code == 200
    # The tool route: refused at every message, the session's first included.
    initialize = await with_studio.rpc(
        "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}},
        token=token,
    )
    assert initialize.status_code == 403
    call = await with_studio.rpc(
        "tools/call", {"name": "find_account", "arguments": {"q": "Hirsch"}}, token=token
    )
    assert call.status_code == 403
    assert call.json()["code"] == "PK-ACCESS-001"
    denied = [r for r in with_studio.audit if r.get("azp") == STUDIO and r["result"] == "denied"]
    assert {r["operation"] for r in denied} == {"initialize", "find_account"}
    # The personal area belongs to Mein Bereich alone.
    assert with_studio.personal is not None
    area = await with_studio.personal.get(
        personal.SUMMARY_PATH, headers={"authorization": f"Bearer {token}"}
    )
    assert (area.status_code, area.json()["code"]) == (403, "forbidden")


async def test_mein_bereich_keeps_describe_access_and_no_other_tool(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get("/api/v1/App/user").mock(
        return_value=httpx.Response(200, json={"user": {"id": "6560a1b2c3d4e5f99"}, "acl": {}})
    )
    token = make_token(azp=ME)
    initialize = await harness.rpc(
        "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}},
        token=token,
    )
    assert initialize.status_code == 200
    described = await harness.rpc(
        "tools/call", {"name": "describe_access", "arguments": {}}, token=token
    )
    assert described.status_code == 200
    found = await harness.rpc(
        "tools/call", {"name": "find_account", "arguments": {"q": "Hirsch"}}, token=token
    )
    assert found.status_code == 403
    rows = [r for r in harness.audit if r.get("operation") == "find_account"]
    assert [(r["result"], r["azp"], r["error_code"]) for r in rows] == [
        ("denied", ME, "PK-ACCESS-001")
    ]


async def test_the_chat_relay_keeps_every_tool(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    assert not tasks.mcp_refusal("papaia-chat-relay", "find_account", {ME})
    assert tasks.mcp_refusal(STUDIO, "initialize", {ME, STUDIO})
    assert not tasks.mcp_refusal(STUDIO, "initialize", {ME})


def test_task_clients_must_be_client_names(tmp_path: Path) -> None:
    from conftest import settings_for

    assert settings_for(tmp_path, task_clients=" papaia-me ,x-y ").task_client_set == {
        "papaia-me",
        "x-y",
    }
    with pytest.raises(ValueError, match="TASK_CLIENTS"):
        settings_for(tmp_path, task_clients="papaia-me,Bad Name")
