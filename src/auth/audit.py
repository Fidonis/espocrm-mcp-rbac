"""The server's ``papaia.audit/1`` rows.

The check chain hands each rejection to the audit sink; the tools add one row
per write, per call under a service account and per refusal that happens after
the chain (EspoCRM refused, unknown user). They are records, not diagnostics:
the logging level cannot switch them off. A row never carries a token, a
payload, a title or a search text; the format admits identifiers only.

Every row goes two ways (:class:`DeliveringAudit`):

- a copy as one JSON document per line, to a file (``AUDIT_FILE``) or to
  standard error (:class:`AuditLog`);
- the kit's outbox (``FileAuditWriter``) in a SQLite file of its own
  (``AUDIT_OUTBOX_FILE``), which a delivery thread sends to ``papaia-audit`` over
  mutual TLS with the source certificate in ``AUDIT_CLIENT_DIR``
  (``contract/audit.md`` of the kit). The effect happens in EspoCRM, so each row
  is committed in a transaction of its own right after EspoCRM answered.

Without the ingest settings, or when the outbox cannot be used, the server
keeps working with the copy alone and logs one warning. A certificate that is
missing or unreadable keeps the rows queued in the outbox until it can be read.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import sys
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from papaia_kit.audit import AuditEventError
from papaia_kit.audit.outbox import OutboxError
from papaia_kit.audit.transport import HttpsIngestTransport, IngestError, IngestTransport
from papaia_kit.audit.writer import FileAuditWriter
from papaia_kit.authz import AUDIT_FORMAT, AuditSink, Principal

logger = logging.getLogger(__name__)

# The files of the core's client folder (infra/audit/clients/<source>/).
CLIENT_FILES = ("client.crt", "client.key", "ca.crt")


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
    detail: Mapping[str, Any] | None = None,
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
    if detail is not None:
        row["detail"] = dict(detail)
    return row


class ClientFolderTransport:
    """``HttpsIngestTransport`` from the core's client folder, built when it can be.

    The certificate is loaded on the first batch, not at start: a folder that is
    still empty or a key the service user cannot read yet keeps the rows in the
    outbox (the writer retries with backoff) instead of losing them. ``papaia-ctl
    audit cert`` replaces the three files; a renewed certificate is used from the
    next batch on, without a restart. The files' content never appears in a
    message, and an unusable folder is logged once until it changes.
    """

    def __init__(self, folder: str | Path, *, url: str) -> None:
        if urlsplit(url).scheme != "https":
            raise ValueError("AUDIT_INGEST_URL must be an https URL")
        self._folder = Path(folder)
        self._url = url
        self._lock = threading.Lock()
        self._stamp: tuple[tuple[int, int], ...] | None = None
        self._transport: HttpsIngestTransport | None = None
        self._reported: str | None = None

    def _read_stamp(self) -> tuple[tuple[int, int], ...]:
        stamps = []
        for name in CLIENT_FILES:
            info = (self._folder / name).stat()
            stamps.append((info.st_mtime_ns, info.st_size))
        return tuple(stamps)

    def _build(self) -> HttpsIngestTransport:
        return HttpsIngestTransport(
            cert_file=self._folder / "client.crt",
            key_file=self._folder / "client.key",
            ca_file=self._folder / "ca.crt",
            url=self._url,
        )

    def _current(self) -> HttpsIngestTransport:
        with self._lock:
            try:
                stamp = self._read_stamp()
                if stamp != self._stamp or self._transport is None:
                    renewed = self._transport is not None
                    self._transport = self._build()
                    self._stamp = stamp
                    self._reported = None
                    if renewed:
                        logger.info("Audit client certificate reloaded")
            except (OSError, ValueError) as exc:
                reason = exc.__class__.__name__
                if self._reported != reason:
                    self._reported = reason
                    logger.warning("Audit client folder not usable (%s); rows stay queued", reason)
                if self._transport is None:
                    raise IngestError("tls", reason) from None
                # Mid-replacement: keep the last good certificate.
            return self._transport

    def send(self, body: bytes) -> bytes:
        return self._current().send(body)


class DeliveringAudit:
    """The audit sink: the line copy always, the kit's outbox while it is configured.

    Safe to call from several threads. A row the outbox refuses (invalid event,
    unusable file) is still in the copy, a copy that cannot be written does not keep
    the row from the outbox, and both are logged by reason, never by content: the
    request that caused the row is never failed by the audit. EspoCRM has already
    acted, so an error here would only make the caller repeat the write.
    """

    def __init__(
        self,
        copy: AuditSink,
        writer: FileAuditWriter | None = None,
    ) -> None:
        self._copy = copy
        self.writer = writer
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def delivering(self) -> bool:
        return self.writer is not None

    def __call__(self, row: dict[str, Any]) -> None:
        try:
            self._copy(row)
        except (OSError, ValueError) as exc:
            # A full or read-only disk, or standard error closed at shutdown.
            logger.error("Audit copy not written: %s", exc.__class__.__name__)
        if self.writer is None:
            return
        try:
            self.writer.record(row)
        except AuditEventError as exc:
            # Field paths and rules only; the kit never repeats a value.
            logger.error("Audit row refused by the outbox: %s", "; ".join(exc.problems[:3]))
        except (OutboxError, sqlite3.Error, OSError) as exc:
            logger.error("Audit outbox not writable: %s", exc.__class__.__name__)

    def start(self) -> None:
        """Start the one delivery loop of the outbox, in a thread of its own."""
        if self.writer is None or self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self.writer.run, args=(self._stop,), name="audit-delivery", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None


def build_audit(
    *,
    audit_file: str | None,
    outbox_file: str | None,
    client_dir: str | None,
    ingest_url: str,
    writer_name: str,
    source: str,
    transport: IngestTransport | None = None,
    copy: AuditSink | None = None,
) -> DeliveringAudit:
    """The sink of the settings; falls back to the copy alone with one warning.

    ``transport`` replaces the client folder (tests).
    """
    line_copy: AuditSink = copy or AuditLog(audit_file)
    if not outbox_file and not (client_dir or transport):
        logger.warning(
            "Audit delivery to papaia-audit is off (AUDIT_OUTBOX_FILE and AUDIT_CLIENT_DIR "
            "unset); audit rows reach %s only",
            "AUDIT_FILE" if audit_file else "standard error",
        )
        return DeliveringAudit(line_copy)
    missing = [
        name
        for name, value in (
            ("AUDIT_OUTBOX_FILE", outbox_file),
            ("AUDIT_CLIENT_DIR", client_dir or transport),
        )
        if not value
    ]
    if missing:
        logger.warning(
            "Audit delivery to papaia-audit is off: %s unset; audit rows reach the copy only",
            ", ".join(missing),
        )
        return DeliveringAudit(line_copy)
    if writer_name.split("/", 1)[0] != source:
        # papaia-audit refuses every row whose writer is not of the certificate's
        # source, the markers of set-aside rows included.
        logger.warning(
            "Audit delivery to papaia-audit is off: AUDIT_WRITER must be %s or start "
            "with %s/; audit rows reach the copy only",
            source,
            source,
        )
        return DeliveringAudit(line_copy)
    try:
        ingest = transport or ClientFolderTransport(str(client_dir), url=ingest_url)
        # With the source's name the writer sets a row papaia-audit refuses for good
        # aside and sends a marker in its place, so it never holds back later rows.
        writer = FileAuditWriter(str(outbox_file), ingest, source=source)
    except (OutboxError, ValueError, OSError, sqlite3.Error) as exc:
        logger.warning(
            "Audit delivery to papaia-audit is off: outbox or ingest address not "
            "usable (%s); audit rows reach the copy only",
            exc.__class__.__name__,
        )
        return DeliveringAudit(line_copy)
    logger.info("Audit rows are delivered to papaia-audit through the outbox")
    return DeliveringAudit(line_copy, writer)
