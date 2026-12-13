"""The declaration and the server agree: tools/list, operations.json, exposes-entry.yaml."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from papaia_kit.conformance.manifest import check_manifest_documents

from conftest import Harness
from mcp_app.operations import OPERATIONS

pytestmark = pytest.mark.anyio

ROOT = Path(__file__).resolve().parent.parent
DECLARATION = ROOT / "src" / "mcp_app" / "operations.json"
ENTRY = ROOT / "exposes-entry.yaml"


def _declared() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(DECLARATION.read_text(encoding="utf-8"))
    return data


def _entry() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(ENTRY.read_text(encoding="utf-8"))
    return data


async def test_tools_list_matches_operations_json(
    harness: Harness, make_token: Callable[..., str]
) -> None:
    response = await harness.rpc("tools/list", token=make_token())
    tools = response.json()["result"]["tools"]
    declared = {op["name"]: op for op in _declared()["operations"]}
    assert sorted(tool["name"] for tool in tools) == sorted(declared)
    for tool in tools:
        op = declared[tool["name"]]
        assert tool["inputSchema"] == op["input_schema"]
        assert tool["outputSchema"] == op["output_schema"]
        assert tool["description"] == op["description"]["en"]
        hints = tool["annotations"]
        assert hints["readOnlyHint"] is (op["effect"] in ("read", "check"))


def test_every_schema_is_strict() -> None:
    def walk(schema: Any, where: str) -> None:
        if isinstance(schema, dict):
            if schema.get("type") == "object":
                assert schema.get("additionalProperties") is False, where
            for key, value in schema.items():
                walk(value, f"{where}.{key}")
        elif isinstance(schema, list):
            for index, value in enumerate(schema):
                walk(value, f"{where}[{index}]")

    for op in _declared()["operations"]:
        walk(op["input_schema"], f"{op['name']}.input")
        walk(op["output_schema"], f"{op['name']}.output")


def test_exposes_entry_carries_exactly_the_declared_operations() -> None:
    entry = _entry()
    declared = _declared()
    assert entry["id"] == declared["entry"] == "espocrm.crm"
    assert entry["audience"] == declared["audience"] == "mcp-espocrm"
    assert entry["operations"] == declared["operations"]
    assert set(OPERATIONS) == {op["name"] for op in entry["operations"]}


def test_exposes_entry_passes_the_kit_manifest_suite() -> None:
    manifest = {"name": "espocrm", "exposes": [_entry()]}
    result = check_manifest_documents([("papaia-app.yaml", manifest)])
    assert result.cases
    assert result.ok, [(case.name, case.failures) for case in result.failed]


def test_exposes_entry_matches_the_interface() -> None:
    entry = _entry()
    assert entry["kind"] == "mcp"
    assert entry["address"] == {
        "service": "espocrm-mcp",
        "port": 8000,
        "scheme": "http",
        "path": "/mcp",
    }
    assert entry["identity"] == ["person", "service"]
    assert entry["standard_operations"] == ["describe_access", "check_access"]
    assert [role["name"] for role in entry["roles"]] == ["espocrm-user", "espocrm-admin"]
    assert [event["name"] for event in entry["events"]] == [
        "account.created",
        "opportunity.won",
        "case.created",
    ]
    effects = {op["name"]: (op["effect"], op["retry"]) for op in entry["operations"]}
    assert effects == {
        "find_account": ("read", "safe"),
        "get_account": ("read", "safe"),
        "find_contact": ("read", "safe"),
        "list_activities": ("read", "safe"),
        "list_opportunities": ("read", "safe"),
        "add_note": ("write", "at_most_once"),
        "log_call": ("write", "at_most_once"),
        "create_task": ("write", "at_most_once"),
        "describe_access": ("read", "safe"),
        "check_access": ("check", "safe"),
    }
    for op in entry["operations"]:
        assert op["via"] == "tools" and op["rights_check"] == "server"
        expected = "internal" if op["name"] in ("check_access", "describe_access") else "personal"
        assert op["data_class_max"] == expected
    for event in entry["events"]:
        assert event["data_class_max"] == "internal"
    text = ENTRY.read_text(encoding="utf-8")
    # No $id anywhere, no YAML anchors or aliases (the kit's loader refuses them).
    assert "$id" not in text
    assert re.search(r"(^|\s)[&*][A-Za-z0-9_]+", text) is None
