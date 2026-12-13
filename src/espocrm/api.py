"""The operations of ``espocrm.crm`` as EspoCRM REST calls and their field mapping.

Every function takes an :class:`~espocrm.client.EspoClient` that acts as the
caller and returns the declared output shape: EspoCRM field names are mapped
to the catalog's names here and nowhere else, and fields the declaration does
not name are dropped.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any

from mcp_app.errors import ACCESS, INPUT, EnvelopeError

from .client import EspoClient, QueryParams, UnknownUserError, checked_id

CLOSED_STAGES = ("Closed Won", "Closed Lost")
# Rows a sub-list of get_account shows at most.
SUBLIST_MAX = 50
# Characters of a note's text that list_activities shows as its title.
NOTE_TITLE_MAX = 120
PARENT_TYPES = ("Account", "Contact", "Opportunity", "Case")
ACTIVITY_SCOPES = {"Meeting": "meeting", "Call": "call", "Email": "email"}

ACCOUNT_LIST_FIELDS = "id,name,type,website,billingAddressCity"
CONTACT_LIST_FIELDS = "id,name,accountId,accountName,emailAddress,phoneNumber"
ACCOUNT_CONTACT_FIELDS = "id,name,title,accountRole,emailAddress,phoneNumber"
OPPORTUNITY_FIELDS = "id,name,accountId,stage,amount,amountCurrency,closeDate"
TASK_FIELDS = "id,name,dateEnd,dateEndDate,createdAt,assignedUserName"


# ---------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value != "" else None


def _number(value: Any) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return value


def _rows(answer: Any) -> list[dict[str, Any]]:
    """The ``list`` of an EspoCRM list answer, objects only."""
    rows = answer.get("list") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict) and _text(row.get("id"))]


def _total(answer: Any, rows: list[dict[str, Any]]) -> int:
    """EspoCRM's total of a list answer; it reports -1 or -2 when it did not count."""
    total = answer.get("total") if isinstance(answer, dict) else None
    if isinstance(total, int) and not isinstance(total, bool) and total >= len(rows):
        return total
    return len(rows)


def espo_datetime_to_iso(value: Any) -> str | None:
    """``2026-11-29 12:34:56`` (EspoCRM, UTC) as ``2026-11-29T12:34:56Z``; a date stays."""
    text = _text(value)
    if text is None:
        return None
    try:
        moment = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        try:
            return date.fromisoformat(text).isoformat()
        except ValueError:
            return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_to_espo_datetime(value: str) -> datetime:
    """An RFC 3339 date-time with offset as an aware UTC datetime."""
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise EnvelopeError(INPUT, where="date_start") from None
    if moment.tzinfo is None:
        raise EnvelopeError(INPUT, where="date_start")
    return moment.astimezone(UTC)


def _espo(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _open_stage_filter(index: int = 0) -> list[tuple[str, str | int]]:
    params: list[tuple[str, str | int]] = [
        (f"where[{index}][type]", "notIn"),
        (f"where[{index}][attribute]", "stage"),
    ]
    params += [(f"where[{index}][value][]", stage) for stage in CLOSED_STAGES]
    return params


async def _sublist(client: EspoClient, path: str, params: QueryParams) -> list[dict[str, Any]]:
    """A related list that the caller may not be allowed to see: empty then."""
    try:
        return _rows(await client.get(path, params))
    except UnknownUserError:
        raise
    except EnvelopeError as exc:
        if exc.code != ACCESS:
            raise
        return []


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


async def find_account(client: EspoClient, q: str, limit: int) -> dict[str, Any]:
    answer = await client.get(
        "/Account",
        [
            ("textFilter", q),
            ("maxSize", limit),
            ("offset", 0),
            ("select", ACCOUNT_LIST_FIELDS),
            ("orderBy", "name"),
            ("order", "asc"),
        ],
    )
    rows = _rows(answer)
    return {
        "count": _total(answer, rows),
        "accounts": [
            {
                "id": row["id"],
                "name": _text(row.get("name")) or "",
                "type": _text(row.get("type")),
                "website": _text(row.get("website")),
                "city": _text(row.get("billingAddressCity")),
            }
            for row in rows
        ],
    }


async def get_account(
    client: EspoClient, account_id: str, public_url: str | None
) -> dict[str, Any]:
    account_id = checked_id(account_id)
    account = await client.get(f"/Account/{account_id}")
    if not isinstance(account, dict) or account.get("id") != account_id:
        raise EnvelopeError(ACCESS)
    contacts = await _sublist(
        client,
        f"/Account/{account_id}/contacts",
        [
            ("select", ACCOUNT_CONTACT_FIELDS),
            ("maxSize", SUBLIST_MAX),
            ("orderBy", "name"),
            ("order", "asc"),
        ],
    )
    opportunities = await _sublist(
        client,
        f"/Account/{account_id}/opportunities",
        [
            ("select", OPPORTUNITY_FIELDS),
            ("maxSize", SUBLIST_MAX),
            ("orderBy", "closeDate"),
            ("order", "asc"),
            *_open_stage_filter(),
        ],
    )
    teams_names = account.get("teamsNames")
    teams = (
        sorted(name for name in teams_names.values() if isinstance(name, str))
        if isinstance(teams_names, dict)
        else []
    )
    return {
        "id": account_id,
        "name": _text(account.get("name")) or "",
        "type": _text(account.get("type")),
        "industry": _text(account.get("industry")),
        "website": _text(account.get("website")),
        "phone": _text(account.get("phoneNumber")),
        "email": _text(account.get("emailAddress")),
        "city": _text(account.get("billingAddressCity")),
        "country": _text(account.get("billingAddressCountry")),
        "description": _text(account.get("description")),
        "assigned_user": _text(account.get("assignedUserName")),
        "teams": teams,
        "contacts": [
            {
                "id": row["id"],
                "name": _text(row.get("name")) or "",
                "title": _text(row.get("title")) or _text(row.get("accountRole")),
                "email": _text(row.get("emailAddress")),
                "phone": _text(row.get("phoneNumber")),
            }
            for row in contacts
        ],
        "open_opportunities": [
            {
                "id": row["id"],
                "name": _text(row.get("name")) or "",
                "stage": _text(row.get("stage")),
                "amount": _number(row.get("amount")),
                "close_date": espo_datetime_to_iso(row.get("closeDate")),
            }
            for row in opportunities
        ],
        "link": f"{public_url}/#Account/view/{account_id}" if public_url else None,
    }


async def find_contact(client: EspoClient, q: str, limit: int) -> dict[str, Any]:
    answer = await client.get(
        "/Contact",
        [
            ("textFilter", q),
            ("maxSize", limit),
            ("offset", 0),
            ("select", CONTACT_LIST_FIELDS),
            ("orderBy", "name"),
            ("order", "asc"),
        ],
    )
    rows = _rows(answer)
    return {
        "count": _total(answer, rows),
        "contacts": [
            {
                "id": row["id"],
                "name": _text(row.get("name")) or "",
                "account_id": _text(row.get("accountId")),
                "account_name": _text(row.get("accountName")),
                "email": _text(row.get("emailAddress")),
                "phone": _text(row.get("phoneNumber")),
            }
            for row in rows
        ],
    }


def _note_title(post: Any) -> str:
    text = _text(post) or ""
    first = text.strip().splitlines()[0] if text.strip() else ""
    return first if len(first) <= NOTE_TITLE_MAX else first[: NOTE_TITLE_MAX - 1] + "…"


async def list_activities(client: EspoClient, account_id: str, limit: int) -> dict[str, Any]:
    """Meetings, calls and e-mails (planned and past), tasks and notes of one account.

    The account itself is read first, so an account the caller cannot see is
    refused as a whole; a kind of activity the caller may not see is left out.
    """
    account_id = checked_id(account_id)
    await client.get(f"/Account/{account_id}", [("select", "id")])
    page: list[tuple[str, str | int]] = [("maxSize", limit), ("offset", 0)]
    items: list[dict[str, Any]] = []
    for kind in ("activities", "history"):
        for row in await _sublist(client, f"/Activities/Account/{account_id}/{kind}", page):
            scope = ACTIVITY_SCOPES.get(str(row.get("_scope")))
            if scope is None:
                continue
            items.append(
                {
                    "type": scope,
                    "id": row["id"],
                    "title": _text(row.get("name")) or "",
                    "date": espo_datetime_to_iso(row.get("dateStart"))
                    or espo_datetime_to_iso(row.get("dateStartDate")),
                    "by": _text(row.get("assignedUserName")) or _text(row.get("createdByName")),
                }
            )
    tasks = await _sublist(
        client,
        f"/Account/{account_id}/tasks",
        [("select", TASK_FIELDS), ("orderBy", "createdAt"), ("order", "desc"), *page],
    )
    for row in tasks:
        items.append(
            {
                "type": "task",
                "id": row["id"],
                "title": _text(row.get("name")) or "",
                "date": espo_datetime_to_iso(row.get("dateEnd"))
                or espo_datetime_to_iso(row.get("dateEndDate"))
                or espo_datetime_to_iso(row.get("createdAt")),
                "by": _text(row.get("assignedUserName")),
            }
        )
    for row in await _sublist(client, f"/Account/{account_id}/posts", page):
        items.append(
            {
                "type": "note",
                "id": row["id"],
                "title": _note_title(row.get("post")),
                "date": espo_datetime_to_iso(row.get("createdAt")),
                "by": _text(row.get("createdByName")),
            }
        )
    seen: set[tuple[str, str]] = set()
    unique = []
    for item in items:
        key = (item["type"], item["id"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    # Newest first; items without a date last.
    unique.sort(key=lambda item: item["date"] or "", reverse=True)
    return {"items": unique[:limit]}


async def list_opportunities(
    client: EspoClient, account_id: str | None, open_only: bool, limit: int
) -> dict[str, Any]:
    params: list[tuple[str, str | int]] = [
        ("select", OPPORTUNITY_FIELDS),
        ("maxSize", limit),
        ("offset", 0),
        ("orderBy", "closeDate"),
        ("order", "asc"),
    ]
    if open_only:
        params += _open_stage_filter()
    if account_id is not None:
        path = f"/Account/{checked_id(account_id)}/opportunities"
    else:
        path = "/Opportunity"
    answer = await client.get(path, params)
    rows = _rows(answer)
    return {
        "count": _total(answer, rows),
        "opportunities": [
            {
                "id": row["id"],
                "name": _text(row.get("name")) or "",
                "account_id": _text(row.get("accountId")) or account_id,
                "stage": _text(row.get("stage")),
                "amount": _number(row.get("amount")),
                "currency": _text(row.get("amountCurrency")),
                "close_date": espo_datetime_to_iso(row.get("closeDate")),
            }
            for row in rows
        ],
    }


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------


def _created_id(answer: Any) -> str:
    created = answer.get("id") if isinstance(answer, dict) else None
    if not isinstance(created, str) or not created:
        raise EnvelopeError("PK-UPSTREAM-001")
    return created


async def add_note(
    client: EspoClient, parent_type: str, parent_id: str, text: str
) -> dict[str, Any]:
    if parent_type not in PARENT_TYPES:
        raise EnvelopeError(INPUT, where="parent_type")
    parent_id = checked_id(parent_id)
    answer = await client.post(
        "/Note",
        {"type": "Post", "post": text, "parentType": parent_type, "parentId": parent_id},
    )
    return {"id": _created_id(answer), "parent_type": parent_type, "parent_id": parent_id}


async def log_call(
    client: EspoClient,
    *,
    account_id: str,
    subject: str,
    date_start: str,
    duration_minutes: int,
    direction: str,
    description: str | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    account_id = checked_id(account_id)
    start = iso_to_espo_datetime(date_start)
    end = start + timedelta(minutes=duration_minutes)
    # A call that started in the past is logged as held; one ahead is planned.
    held = start <= (now or datetime.now(UTC))
    body: dict[str, Any] = {
        "name": subject,
        "dateStart": _espo(start),
        "dateEnd": _espo(end),
        "direction": direction,
        "status": "Held" if held else "Planned",
        "parentType": "Account",
        "parentId": account_id,
    }
    if description:
        body["description"] = description
    return {"id": _created_id(await client.post("/Call", body))}


async def create_task(
    client: EspoClient,
    *,
    parent_type: str,
    parent_id: str,
    name: str,
    due_date: str | None,
    description: str | None,
) -> dict[str, Any]:
    if parent_type not in PARENT_TYPES:
        raise EnvelopeError(INPUT, where="parent_type")
    parent_id = checked_id(parent_id)
    body: dict[str, Any] = {"name": name, "parentType": parent_type, "parentId": parent_id}
    if due_date is not None:
        try:
            due = date.fromisoformat(due_date)
        except ValueError:
            raise EnvelopeError(INPUT, where="due_date") from None
        # An all-day due date, as EspoCRM's own form stores it (end of that day, UTC).
        body["dateEndDate"] = due.isoformat()
        body["dateEnd"] = _espo(datetime(due.year, due.month, due.day) + timedelta(days=1))
    if description:
        body["description"] = description
    return {"id": _created_id(await client.post("/Task", body))}
