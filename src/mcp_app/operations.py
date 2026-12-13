"""The declared operations of the catalog entry ``espocrm.crm``.

``operations.json`` holds every tool of this server exactly as the add-on
manifest declares it in ``exposes:`` (catalog schema exposes.v1; the complete
entry is ``exposes-entry.yaml`` at the repository root): name, version, title,
description, effect, retry class, input and output schema, data class and
resource. ``tools/list`` reports exactly these schemas, and a call is checked
against the input schema before it runs, so what the catalog promises and what
the server accepts are the same. A change of an input schema is a change of the
declaration and needs a new operation ``version`` there.
"""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from fastmcp.tools import FunctionTool, ToolResult
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import best_match
from mcp.types import ToolAnnotations
from papaia_kit.authz import Effect

from .errors import INPUT, EnvelopeError

logger = logging.getLogger(__name__)

_DECLARATION = Path(__file__).with_name("operations.json")


@dataclass(frozen=True)
class Operation:
    name: str
    version: int
    title: str
    description: str
    effect: Effect
    retry: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    data_class_max: str
    resource_type: str | None

    @property
    def annotations(self) -> ToolAnnotations:
        """MCP hints derived from the declared effect and retry class."""
        return ToolAnnotations(
            title=self.title,
            read_only_hint=self.effect in (Effect.READ, Effect.CHECK),
            destructive_hint=self.effect is Effect.DELETE,
            idempotent_hint=self.retry in ("safe", "idempotent"),
            open_world_hint=False,
        )


def load_operations(path: Path = _DECLARATION) -> dict[str, Operation]:
    data = json.loads(path.read_text(encoding="utf-8"))
    operations: dict[str, Operation] = {}
    for item in data["operations"]:
        resource = item.get("resource")
        operations[item["name"]] = Operation(
            name=item["name"],
            version=item["version"],
            title=item["title"]["en"],
            description=item["description"]["en"],
            effect=Effect(item["effect"]),
            retry=item["retry"],
            input_schema=item["input_schema"],
            output_schema=item["output_schema"],
            data_class_max=item["data_class_max"],
            resource_type=resource["type"] if isinstance(resource, dict) else None,
        )
    return operations


OPERATIONS = load_operations()
_VALIDATORS: dict[str, Draft202012Validator] = {}


def _where(path: Any) -> str:
    parts = [str(p) for p in path]
    return ".".join(parts) if parts else "arguments"


class DeclaredTool(FunctionTool):
    """A tool whose input schema is the declared one, enforced before the call.

    A refusal names the field and the rule only, never the value, so no
    argument (a search text, a note) ends up in an error or a log line.
    """

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        schema = self.parameters
        # A model may send null for an optional field it means to leave out;
        # that is read as left out, never passed on as a value.
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        arguments = {
            key: value
            for key, value in arguments.items()
            if not (value is None and key in properties and key not in required)
        }
        cache_key = json.dumps(schema, sort_keys=True)
        validator = _VALIDATORS.get(cache_key)
        if validator is None:
            validator = Draft202012Validator(schema, format_checker=FormatChecker())
            _VALIDATORS[cache_key] = validator
        error = best_match(validator.iter_errors(arguments))
        if error is not None:
            logger.info(
                "Refused input of %s: %s: %s", self.name, _where(error.path), error.validator
            )
            raise EnvelopeError(INPUT, where=_where(error.path))
        return await super().run(arguments)


def declared_tool(fn: Callable[..., Any], operation: Operation | None = None) -> DeclaredTool:
    """Wrap ``fn`` as the declared operation of the same name."""
    op = operation or OPERATIONS[fn.__name__]
    tool = cast(
        DeclaredTool,
        DeclaredTool.from_function(
            fn,
            name=op.name,
            title=op.title,
            description=op.description,
            annotations=op.annotations,
            output_schema=copy.deepcopy(op.output_schema),
        ),
    )
    tool.parameters = copy.deepcopy(op.input_schema)
    return tool
