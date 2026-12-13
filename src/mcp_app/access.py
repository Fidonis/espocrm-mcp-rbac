"""The standard operations ``describe_access`` and ``check_access``.

Both answer with the caller's own rights in EspoCRM, as EspoCRM decides them
for the user the token signs in: rights and identifiers only, never a name,
title or other content.

``describe_access`` reads the caller's ACL table (``GET /api/v1/App/user``,
field ``acl.table``) and reports, per resource type, which rights the caller
holds on which set of records. EspoCRM grants rights by level rather than by
record, so the sets are patterns:

- ``*``: every record of the type (level ``all``, or ``yes`` for types
  without levels);
- ``team:*``: records of one of the caller's teams, and the caller's own;
- ``own:*``: records assigned to the caller (or created by the caller where
  the type has no assigned user);
- ``parent:*`` (notes only): notes on records the caller may read. Notes have
  no ACL of their own in EspoCRM; editing a note is bound to time limits this
  server cannot see, so only ``read`` is reported for them.

Each scope lists every right held on its set; a narrower set is listed only
when it adds a right.

``check_access`` reads each asked record as the caller (``GET`` with
``select=id``; EspoCRM answers 403 or 404 for a record the caller cannot read,
whether it exists or not). ``read`` is allowed when the read succeeds. For
``write`` and ``delete`` the record's assigned user and teams are compared
with the level of the caller's ACL table, the way EspoCRM checks them; an
answer never claims more than EspoCRM would allow.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from espocrm.client import EspoClient, UnknownUserError
from mcp_app.errors import ACCESS, EnvelopeError

# Resource types of the catalog entry and their EspoCRM entity types.
RESOURCE_TYPES: dict[str, str] = {
    "account": "Account",
    "contact": "Contact",
    "opportunity": "Opportunity",
    "case": "Case",
    "note": "Note",
    "call": "Call",
    "task": "Task",
}
RIGHTS = ("read", "write", "delete")
# EspoCRM ACL actions behind the catalog's rights.
_ACTIONS = {"read": "read", "write": "edit", "delete": "delete"}
# Breadth of an EspoCRM level; the patterns in the order of their breadth.
ALL, TEAM, OWN = 3, 2, 1
_BREADTH = {"all": ALL, "yes": ALL, "team": TEAM, "own": OWN}
_PATTERNS = (("*", ALL), ("team:*", TEAM), ("own:*", OWN))
CHECK_MAX = 100
# Parallel record reads of one check_access call.
_PARALLEL_READS = 8


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _acl_table(user_data: Any) -> Mapping[str, Any]:
    acl = user_data.get("acl") if isinstance(user_data, dict) else None
    table = acl.get("table") if isinstance(acl, dict) else None
    return table if isinstance(table, dict) else {}


def _user(user_data: Any) -> tuple[str | None, frozenset[str]]:
    user = user_data.get("user") if isinstance(user_data, dict) else None
    if not isinstance(user, dict):
        return None, frozenset()
    user_id = user.get("id") if isinstance(user.get("id"), str) else None
    teams = user.get("teamsIds")
    if not isinstance(teams, list):
        return user_id, frozenset()
    return user_id, frozenset(t for t in teams if isinstance(t, str))


def _breadth(entry: Any, right: str) -> int:
    """How widely the caller holds ``right`` on one type, from its ACL table entry."""
    if entry is True:
        return ALL if right == "read" else 0
    if not isinstance(entry, dict):
        return 0
    return _BREADTH.get(str(entry.get(_ACTIONS[right])), 0)


def scopes_for(resource_type: str, entry: Any) -> list[dict[str, Any]]:
    """The describe_access scopes of one resource type."""
    if resource_type == "note":
        return (
            [{"resource_type": "note", "ids_or_pattern": "parent:*", "rights": ["read"]}]
            if entry is True or _breadth(entry, "read") > 0
            else []
        )
    scopes: list[dict[str, Any]] = []
    previous: list[str] = []
    for pattern, needed in _PATTERNS:
        rights = [right for right in RIGHTS if _breadth(entry, right) >= needed]
        if rights and rights != previous:
            scopes.append(
                {"resource_type": resource_type, "ids_or_pattern": pattern, "rights": rights}
            )
        previous = rights or previous
    return scopes


async def describe_access(client: EspoClient) -> dict[str, Any]:
    """``{scopes, as_of}`` from the caller's ACL table."""
    table = _acl_table(await client.get("/App/user"))
    scopes: list[dict[str, Any]] = []
    for resource_type, entity in RESOURCE_TYPES.items():
        scopes += scopes_for(resource_type, table.get(entity))
    return {"scopes": scopes, "as_of": _now()}


def _owner(record: Mapping[str, Any], user_id: str | None) -> bool:
    if user_id is None:
        return False
    if "assignedUserId" in record or "assignedUsersIds" in record:
        assigned = record.get("assignedUsersIds")
        return record.get("assignedUserId") == user_id or (
            isinstance(assigned, list) and user_id in assigned
        )
    return record.get("createdById") == user_id


def _in_team(record: Mapping[str, Any], team_ids: frozenset[str]) -> bool:
    teams = record.get("teamsIds")
    if not isinstance(teams, list):
        return False
    return bool(team_ids.intersection(t for t in teams if isinstance(t, str)))


def allowed_on(
    resource_type: str,
    record: Mapping[str, Any] | None,
    right: str,
    table: Mapping[str, Any],
    user_id: str | None,
    team_ids: frozenset[str],
) -> bool:
    """Whether the caller holds ``right`` on one record it has read (None: not readable)."""
    if record is None:
        return False
    if right == "read":
        return True
    if resource_type == "note":
        return False
    breadth = _breadth(table.get(RESOURCE_TYPES[resource_type]), right)
    if breadth >= ALL:
        return True
    if breadth == TEAM:
        return _owner(record, user_id) or _in_team(record, team_ids)
    if breadth == OWN:
        return _owner(record, user_id)
    return False


async def _read(
    client: EspoClient, resource_type: str, record_id: str, gate: asyncio.Semaphore
) -> dict[str, Any] | None:
    entity = RESOURCE_TYPES[resource_type]
    async with gate:
        try:
            answer = await client.get(f"/{entity}/{record_id}", [("select", "id")])
        except UnknownUserError:
            raise
        except EnvelopeError as exc:
            if exc.code == ACCESS:
                return None
            raise
    if not isinstance(answer, dict) or answer.get("id") != record_id:
        return None
    return answer


async def check_access(
    client: EspoClient, resources: Sequence[Mapping[str, str]], right: str
) -> dict[str, Any]:
    """``{results}``: for each asked record, in order, whether the caller holds ``right``."""
    asked = [(str(item["type"]), str(item["id"])) for item in resources]
    distinct = list(dict.fromkeys(asked))
    gate = asyncio.Semaphore(_PARALLEL_READS)
    records = await asyncio.gather(
        *(_read(client, kind, record_id, gate) for kind, record_id in distinct)
    )
    readable = dict(zip(distinct, records, strict=True))
    table: Mapping[str, Any] = {}
    user_id: str | None = None
    team_ids: frozenset[str] = frozenset()
    if right != "read" and any(record is not None for record in records):
        user_data = await client.get("/App/user")
        table = _acl_table(user_data)
        user_id, team_ids = _user(user_data)
    return {
        "results": [
            {
                "type": kind,
                "id": record_id,
                "allowed": allowed_on(
                    kind, readable[(kind, record_id)], right, table, user_id, team_ids
                ),
            }
            for kind, record_id in asked
        ]
    }
