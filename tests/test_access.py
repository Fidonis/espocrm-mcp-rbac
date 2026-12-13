"""describe_access and check_access: own rights from EspoCRM, never content."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from conftest import ACCOUNT_ID, CONTACT_ID, Harness, envelope, structured
from mcp_app.access import scopes_for

pytestmark = pytest.mark.anyio

USER_ID = "6560a1b2c3d4e5f99"
TEAM = "6560a1b2c3d4e5f98"
OTHER_ACCOUNT = "6560a1b2c3d4e5f62"
HIDDEN_ACCOUNT = "6560a1b2c3d4e5f63"
NOTE_ID = "6560a1b2c3d4e5f64"

ACL_TABLE: dict[str, Any] = {
    "Account": {"read": "all", "stream": "all", "edit": "team", "delete": "own", "create": "yes"},
    "Contact": {"read": "team", "stream": "team", "edit": "team", "delete": "no", "create": "yes"},
    "Opportunity": {"read": "own", "stream": "own", "edit": "own", "delete": "own", "create": "no"},
    "Case": False,
    "Note": True,
    "Call": {"read": "all", "stream": "all", "edit": "all", "delete": "all", "create": "yes"},
    "Lead": {"read": "all", "edit": "all", "delete": "all", "create": "yes", "stream": "all"},
}
APP_USER = {
    "user": {"id": USER_ID, "userName": "anna", "teamsIds": [TEAM]},
    "acl": {"table": ACL_TABLE, "fieldTable": {}},
    "token": "espo-session-token",
    "preferences": {"signature": "Best regards"},
}


def test_scopes_follow_the_levels() -> None:
    assert scopes_for("account", ACL_TABLE["Account"]) == [
        {"resource_type": "account", "ids_or_pattern": "*", "rights": ["read"]},
        {"resource_type": "account", "ids_or_pattern": "team:*", "rights": ["read", "write"]},
        {
            "resource_type": "account",
            "ids_or_pattern": "own:*",
            "rights": ["read", "write", "delete"],
        },
    ]
    assert scopes_for("contact", ACL_TABLE["Contact"]) == [
        {"resource_type": "contact", "ids_or_pattern": "team:*", "rights": ["read", "write"]},
    ]
    assert scopes_for("case", False) == []
    assert scopes_for("case", None) == []
    assert scopes_for("note", True) == [
        {"resource_type": "note", "ids_or_pattern": "parent:*", "rights": ["read"]}
    ]
    assert scopes_for("call", ACL_TABLE["Call"]) == [
        {"resource_type": "call", "ids_or_pattern": "*", "rights": ["read", "write", "delete"]}
    ]


async def test_describe_access_answers_rights_only(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get("/api/v1/App/user").respond(json=APP_USER)
    result = structured(await harness.call("describe_access", {}, token=make_token()))
    assert set(result) == {"scopes", "as_of"}
    assert result["as_of"].endswith("Z")
    for scope in result["scopes"]:
        assert set(scope) == {"resource_type", "ids_or_pattern", "rights"}
        assert scope["resource_type"] != "lead"  # not a resource type of the entry
    kinds = {scope["resource_type"] for scope in result["scopes"]}
    assert kinds == {"account", "contact", "opportunity", "note", "call"}
    text = repr(result)
    assert "espo-session-token" not in text and "Best regards" not in text and USER_ID not in text


async def test_check_access_read(harness: Harness, make_token: Callable[..., str]) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(
        json={"id": ACCOUNT_ID, "name": "Muster GmbH"}
    )
    hidden = harness.espocrm.get(f"/api/v1/Account/{HIDDEN_ACCOUNT}").respond(403)
    harness.espocrm.get(f"/api/v1/Contact/{CONTACT_ID}").respond(404)
    resources = [
        {"type": "account", "id": ACCOUNT_ID},
        {"type": "account", "id": HIDDEN_ACCOUNT},
        {"type": "contact", "id": CONTACT_ID},
        {"type": "account", "id": ACCOUNT_ID},
    ]
    result = structured(
        await harness.call(
            "check_access", {"resources": resources, "right": "read"}, token=make_token()
        )
    )
    assert result == {
        "results": [
            {"type": "account", "id": ACCOUNT_ID, "allowed": True},
            {"type": "account", "id": HIDDEN_ACCOUNT, "allowed": False},
            {"type": "contact", "id": CONTACT_ID, "allowed": False},
            {"type": "account", "id": ACCOUNT_ID, "allowed": True},
        ]
    }
    assert ("select", "id") in list(hidden.calls.last.request.url.params.multi_items())
    # A read needs no ACL table.
    assert not any("App/user" in str(call.request.url) for call in harness.espocrm.calls)


async def test_check_access_write_and_delete(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get("/api/v1/App/user").respond(json=APP_USER)
    # In the caller's team, assigned to someone else.
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(
        json={"id": ACCOUNT_ID, "assignedUserId": "someone", "teamsIds": [TEAM]}
    )
    # Neither the caller's nor in the caller's team.
    harness.espocrm.get(f"/api/v1/Account/{OTHER_ACCOUNT}").respond(
        json={"id": OTHER_ACCOUNT, "assignedUserId": "someone", "teamsIds": ["x"]}
    )
    harness.espocrm.get(f"/api/v1/Note/{NOTE_ID}").respond(json={"id": NOTE_ID})
    resources = [
        {"type": "account", "id": ACCOUNT_ID},
        {"type": "account", "id": OTHER_ACCOUNT},
        {"type": "note", "id": NOTE_ID},
    ]
    token = make_token()
    write = structured(
        await harness.call("check_access", {"resources": resources, "right": "write"}, token=token)
    )
    assert [row["allowed"] for row in write["results"]] == [True, False, False]
    delete = structured(
        await harness.call("check_access", {"resources": resources, "right": "delete"}, token=token)
    )
    assert [row["allowed"] for row in delete["results"]] == [False, False, False]
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(
        json={"id": ACCOUNT_ID, "assignedUserId": USER_ID, "teamsIds": []}
    )
    own = structured(
        await harness.call(
            "check_access",
            {"resources": [resources[0]], "right": "delete"},
            token=token,
        )
    )
    assert own["results"][0]["allowed"] is True


async def test_check_access_refuses_more_than_100(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    resources = [{"type": "account", "id": ACCOUNT_ID}] * 101
    message = await harness.call(
        "check_access", {"resources": resources, "right": "read"}, token=make_token()
    )
    assert envelope(message)["class"] == "invalid_input"
    assert harness.espocrm.calls.call_count == 0


async def test_check_access_of_an_unknown_user(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    harness.espocrm.get(f"/api/v1/Account/{ACCOUNT_ID}").respond(401)
    message = await harness.call(
        "check_access",
        {"resources": [{"type": "account", "id": ACCOUNT_ID}], "right": "read"},
        token=make_token(),
    )
    assert envelope(message)["class"] == "forbidden_or_not_found"
