"""The server's ``papaia.audit/1`` rows.

The check chain hands each rejection to :class:`AuditLog`; the tools add one row
per write, per call under a service account and per refusal that happens after
the chain (EspoCRM refused, unknown user). Rows are written as one JSON
document per line, to a file (``AUDIT_FILE``) or to standard error. They are
records, not diagnostics: the logging level cannot switch them off. A row
never carries a token, a payload, a title or a search text; the format admits
identifiers only.

Delivery to ``papaia-audit`` through the kit's outbox (``FileAuditWriter``) is
not wired yet; the platform collects the lines from the file or the container
log until then.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from papaia_kit.authz import AUDIT_FORMAT, Principal


def timestamp() -> str:
    """UTC time with milliseconds, the form papaia.audit/1 requires."""
    moment = datetime.now(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


class AuditLog:
    """Appends rows as JSON lines; safe to call from several threads."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path else None
        self._lock = threading.Lock()
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, row: Mapping[str, Any]) -> None:
        line = json.dumps(dict(row), sort_keys=True, separators=(",", ":"))
        with self._lock:
            if self._path is None:
                sys.stderr.write(line + "\n")
                sys.stderr.flush()
                return
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()


def operation_row(
    principal: Principal,
    *,
    writer: str,
    catalog_id: str,
    operation: str,
    effect: str,
    result: str,
    data_class: str | None = None,
    error_code: str | None = None,
    object_ref: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The server's row of one operation after the chain allowed the request."""
    row: dict[str, Any] = {
        "format": AUDIT_FORMAT,
        "time": timestamp(),
        "writer": writer,
        "result": result,
        "event": "operation",
        **principal.audit_fields(),
        "catalog_id": catalog_id,
        "operation": operation,
        "effect": effect,
    }
    if data_class is not None:
        row["data_class"] = data_class
    if error_code is not None:
        row["error_code"] = error_code
    if object_ref is not None:
        row["object_ref"] = dict(object_ref)
    return row
