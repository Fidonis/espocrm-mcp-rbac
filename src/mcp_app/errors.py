"""Tool errors as the kit's ``error.v1`` envelope in ``error.data`` of a JSON-RPC error.

A tool raises :class:`EnvelopeError` with a kit code; :class:`EnvelopeMiddleware`
turns it (and every other failure of a tool call) into a JSON-RPC error whose
``data`` is the envelope with the request's correlation id. Messages and hints
are the kit's fixed texts: no argument, record content or upstream answer ever
reaches an error.
"""

from __future__ import annotations

import logging
from typing import Any

import mcp.types as mt
from fastmcp.exceptions import FastMCPError, NotFoundError
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.shared.exceptions import MCPError
from papaia_kit.errors import build_envelope, normalize_correlation_id
from pydantic import ValidationError

logger = logging.getLogger(__name__)

# Kit codes used by this server.
ACCESS = "PK-ACCESS-001"  # forbidden_or_not_found
INPUT = "PK-INPUT-001"  # invalid_input
UPSTREAM = "PK-UPSTREAM-001"  # upstream_unavailable
CONTRACT = "PK-CONTRACT-001"  # contract_mismatch
INTERNAL = "PK-INTERNAL-001"  # internal_error

# JSON-RPC: -32602 for invalid params, a server-defined code for the rest.
_RPC_INVALID_PARAMS = -32602
_RPC_SERVER_ERROR = -32001

STATE_CORRELATION_ID = "correlation_id"


class EnvelopeError(FastMCPError):
    """A refused or failed tool call; ``code`` is a kit error code, never a value.

    ``where`` names the field of an invalid input (never its value) for the log.
    """

    def __init__(self, code: str, *, where: str | None = None) -> None:
        # FastMCPError subclasses pass through FastMCP unwrapped and are logged
        # without a traceback at this level.
        super().__init__(code, log_level=logging.INFO)
        self.code = code
        self.where = where


def _correlation_id() -> str:
    try:
        request = get_http_request()
    except RuntimeError:
        return normalize_correlation_id(None)
    return normalize_correlation_id(getattr(request.state, STATE_CORRELATION_ID, None))


def to_mcp_error(code: str) -> MCPError:
    envelope = build_envelope(code, correlation_id=_correlation_id(), lang="en")
    rpc_code = _RPC_INVALID_PARAMS if code == INPUT else _RPC_SERVER_ERROR
    data: dict[str, Any] = envelope.to_dict()
    return MCPError(code=rpc_code, message=envelope.message, data=data)


class EnvelopeMiddleware(Middleware):
    """Maps every failure of a tool call to a JSON-RPC error with the envelope."""

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        try:
            return await call_next(context)
        except EnvelopeError as exc:
            raise to_mcp_error(exc.code) from None
        except MCPError:
            raise
        except NotFoundError:
            # A tool that is not declared never runs (contract_mismatch).
            raise to_mcp_error(CONTRACT) from None
        except ValidationError:
            raise to_mcp_error(INPUT) from None
        except Exception as exc:
            cause = exc.__cause__
            if isinstance(cause, EnvelopeError):
                raise to_mcp_error(cause.code) from None
            # The class name only: an exception text may carry a value.
            logger.error(
                "Tool call failed: %s (%s)",
                exc.__class__.__name__,
                cause.__class__.__name__ if cause is not None else "-",
            )
            raise to_mcp_error(INTERNAL) from None
