"""Delivery of the audit rows to papaia-audit through the kit's outbox, with the copy kept."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from papaia_kit.audit import validate_event
from papaia_kit.audit.transport import IngestError

from auth.audit import AuditLog, ClientFolderTransport, DeliveringAudit, build_audit
from conftest import ALLOWLIST, ESPOCRM, Keys, settings_for, write_allowlist
from mcp_app.server import create_app

WRITER = "mcp-espocrm/espocrm-mcp"
SOURCE = "mcp-espocrm"


class FakeIngest:
    """papaia-audit's ingest: acknowledges every line with a rising seq."""

    def __init__(self) -> None:
        self.batches: list[list[dict[str, Any]]] = []

    def send(self, body: bytes) -> bytes:
        lines = [json.loads(line) for line in body.decode().splitlines()]
        self.batches.append(lines)
        acks = [{"source_seq": row["source_seq"], "seq": 1000 + row["source_seq"]} for row in lines]
        return json.dumps({"acknowledged": acks}).encode()


def _row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "format": "papaia.audit/1",
        "time": "2026-12-14T09:14:03.120Z",
        "writer": WRITER,
        "result": "allowed",
        "event": "operation",
        "correlation_id": "c0a84e2f-91aa-4b3c-8d7e-6f5a4b3c2d1e",
        "role": "server",
        "sub": "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
        "identity_kind": "person",
        "service_account": None,
        "azp": "papaia-work",
        "catalog_id": "espocrm.crm",
        "operation": "add_note",
        "effect": "write",
    }
    row.update(overrides)
    return row


def _depth(path: Path) -> int:
    with sqlite3.connect(path) as conn:
        (count,) = conn.execute("SELECT COUNT(*) FROM audit_outbox").fetchone()
    return int(count)


def _delivering(tmp_path: Path, ingest: FakeIngest, copy: list[dict[str, Any]]) -> DeliveringAudit:
    sink = build_audit(
        audit_file=None,
        outbox_file=str(tmp_path / "state" / "audit" / "outbox.sqlite3"),
        client_dir=None,
        ingest_url="https://papaia-audit:8443/v1/ingest",
        writer_name=WRITER,
        source=SOURCE,
        transport=ingest,
        copy=copy.append,
    )
    assert sink.delivering
    return sink


def test_rows_reach_the_copy_and_the_ingest(tmp_path: Path) -> None:
    (tmp_path / "state").mkdir()
    ingest, copy = FakeIngest(), list[dict[str, Any]]()
    sink = _delivering(tmp_path, ingest, copy)
    sink(_row())
    sink(_row(operation="log_call"))
    assert [r["operation"] for r in copy] == ["add_note", "log_call"]
    outbox = tmp_path / "state" / "audit" / "outbox.sqlite3"
    assert _depth(outbox) == 2
    assert oct(outbox.stat().st_mode & 0o777) == "0o600"
    assert oct(outbox.parent.stat().st_mode & 0o777) == "0o700"

    assert sink.writer is not None
    result = sink.writer.deliver_once()
    assert result.ok
    assert _depth(outbox) == 0
    (batch,) = ingest.batches
    assert [r["source_seq"] for r in batch] == [1, 2]
    for row in batch:
        validate_event(row)
        assert row["writer"] == WRITER


def test_a_row_refused_for_good_does_not_hold_back_later_rows(tmp_path: Path) -> None:
    class Refusing(FakeIngest):
        """Stores the rows before the refused one; 422 once that row comes first."""

        def send(self, body: bytes) -> bytes:
            accepted: list[bytes] = []
            for line in body.splitlines():
                if json.loads(line)["operation"] == "log_call":
                    break
                accepted.append(line)
            if not accepted:
                code = "audit.invalid_submission"
                raise IngestError("rejected", f"status 422 {code}", status=422, code=code)
            return super().send(b"\n".join(accepted))

    (tmp_path / "state").mkdir()
    ingest = Refusing()
    sink = _delivering(tmp_path, ingest, [])
    for operation in ("add_note", "log_call", "create_task"):
        sink(_row(operation=operation))
    assert sink.writer is not None
    outbox = tmp_path / "state" / "audit" / "outbox.sqlite3"
    for _ in range(10):
        if not _depth(outbox):
            break
        sink.writer.deliver_once()
    assert _depth(outbox) == 0
    sent = [row for batch in ingest.batches for row in batch]
    assert [(r["source_seq"], r["operation"]) for r in sent] == [
        (1, "add_note"),
        (2, "audit_outbox.quarantine"),
        (3, "create_task"),
    ]
    assert sent[1]["writer"] == f"{SOURCE}/audit-delivery"
    assert sink.writer.status().quarantined == 1


def test_the_delivery_thread_empties_the_outbox(tmp_path: Path) -> None:
    (tmp_path / "state").mkdir()
    ingest, copy = FakeIngest(), list[dict[str, Any]]()
    sink = _delivering(tmp_path, ingest, copy)
    sink(_row())
    sink.start()
    try:
        deadline = time.monotonic() + 5
        while not ingest.batches and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        sink.stop()
    assert ingest.batches


def test_a_row_the_outbox_refuses_never_fails_the_caller(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "state").mkdir()
    ingest, copy = FakeIngest(), list[dict[str, Any]]()
    sink = _delivering(tmp_path, ingest, copy)
    with caplog.at_level(logging.ERROR, logger="auth.audit"):
        sink(_row(token="eyJhbGciOiJSUzI1NiJ9.e30.c2ln"))
    assert len(copy) == 1
    assert _depth(tmp_path / "state" / "audit" / "outbox.sqlite3") == 0
    assert "refused by the outbox" in caplog.text
    assert "eyJ" not in caplog.text


def test_a_copy_that_cannot_be_written_fails_neither_the_caller_nor_the_outbox(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """EspoCRM has acted already: an error here would only make the caller repeat the write."""

    class Recorder:
        rows: list[dict[str, Any]] = []

        def record(self, row: dict[str, Any]) -> int:
            self.rows.append(row)
            return len(self.rows)

    recorder = Recorder()
    # A folder where the file should be: opening it for writing fails.
    sink = DeliveringAudit(AuditLog(tmp_path), recorder)  # type: ignore[arg-type]
    with caplog.at_level(logging.ERROR, logger="auth.audit"):
        sink(_row())
    assert [r["operation"] for r in recorder.rows] == ["add_note"]
    assert "Audit copy not written" in caplog.text


def test_without_ingest_settings_only_the_copy_with_one_warning(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    with caplog.at_level(logging.WARNING, logger="auth.audit"):
        sink = build_audit(
            audit_file=None,
            outbox_file=None,
            client_dir=None,
            ingest_url="https://papaia-audit:8443/v1/ingest",
            writer_name=WRITER,
            source=SOURCE,
        )
    assert not sink.delivering
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 1
    sink(_row())
    sink.start()  # nothing to start
    sink.stop()
    line = capsys.readouterr().err.strip()
    assert json.loads(line)["operation"] == "add_note"


@pytest.mark.parametrize(
    ("outbox", "client", "writer", "words"),
    [
        ("outbox.sqlite3", None, WRITER, "AUDIT_CLIENT_DIR unset"),
        (None, "client", WRITER, "AUDIT_OUTBOX_FILE unset"),
        ("outbox.sqlite3", "client", "espocrm/espocrm-mcp", "AUDIT_WRITER must be"),
        ("relative.sqlite3", "client", WRITER, "not usable"),
    ],
)
def test_incomplete_or_unusable_settings_keep_the_copy_alone(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    outbox: str | None,
    client: str | None,
    writer: str,
    words: str,
) -> None:
    copy = list[dict[str, Any]]()
    if outbox == "relative.sqlite3":
        outbox_file: str | None = outbox
    else:
        outbox_file = str(tmp_path / "audit" / outbox) if outbox else None
    # An empty client folder: no certificate to present.
    client_dir = tmp_path / "client" if client else None
    if client_dir is not None:
        client_dir.mkdir()
    with caplog.at_level(logging.WARNING, logger="auth.audit"):
        sink = build_audit(
            audit_file=None,
            outbox_file=outbox_file,
            client_dir=str(client_dir) if client_dir else None,
            ingest_url="https://papaia-audit:8443/v1/ingest",
            writer_name=writer,
            source=SOURCE,
            copy=copy.append,
        )
    assert not sink.delivering
    assert words in caplog.text
    sink(_row())
    assert len(copy) == 1


# -- the client folder ---------------------------------------------------------


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _client_folder(folder: Path, name: str) -> None:
    """A CA and a client certificate in the core's layout (client.crt, client.key, ca.crt)."""
    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "platform CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .sign(ca_key, hashes.SHA256())
    )
    # Replaced file by file through a rename, as papaia-ctl audit cert does.
    for file, data in (
        ("client.crt", cert.public_bytes(serialization.Encoding.PEM)),
        ("client.key", _pem_key(key)),
        ("ca.crt", ca.public_bytes(serialization.Encoding.PEM)),
    ):
        staging = folder / f".{file}.tmp"
        staging.write_bytes(data)
        os.replace(staging, folder / file)


def test_a_renewed_client_certificate_is_loaded(tmp_path: Path) -> None:
    folder = tmp_path / "client"
    folder.mkdir()
    _client_folder(folder, SOURCE)
    transport = ClientFolderTransport(folder, url="https://papaia-audit:8443/v1/ingest")
    first = transport._current()
    assert transport._current() is first
    time.sleep(0.01)
    _client_folder(folder, SOURCE)
    assert transport._current() is not first


def test_a_client_folder_mid_replacement_keeps_the_last_certificate(tmp_path: Path) -> None:
    folder = tmp_path / "client"
    folder.mkdir()
    _client_folder(folder, SOURCE)
    transport = ClientFolderTransport(folder, url="https://papaia-audit:8443/v1/ingest")
    first = transport._current()
    (folder / "client.key").unlink()
    assert transport._current() is first


def test_rows_wait_in_the_outbox_until_the_certificate_is_readable(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    folder = tmp_path / "client"
    folder.mkdir()
    sink = build_audit(
        audit_file=None,
        outbox_file=str(tmp_path / "audit" / "outbox.sqlite3"),
        client_dir=str(folder),
        ingest_url="https://papaia-audit:8443/v1/ingest",
        writer_name=WRITER,
        source=SOURCE,
        copy=list[dict[str, Any]]().append,
    )
    assert sink.delivering and sink.writer is not None
    sink(_row())
    with caplog.at_level(logging.WARNING):
        assert not sink.writer.deliver_once().ok
        assert not sink.writer.deliver_once().ok
    assert caplog.text.count("Audit client folder not usable") == 1
    assert _depth(tmp_path / "audit" / "outbox.sqlite3") == 1


def test_a_certificate_that_arrives_later_is_used(tmp_path: Path) -> None:
    folder = tmp_path / "client"
    folder.mkdir()
    transport = ClientFolderTransport(folder, url="https://papaia-audit:8443/v1/ingest")
    with pytest.raises(IngestError):
        transport._current()
    _client_folder(folder, SOURCE)
    assert transport._current() is not None


def test_a_plaintext_ingest_address_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="https"):
        ClientFolderTransport(tmp_path, url="http://papaia-audit:8443/v1/ingest")


def test_build_audit_uses_the_client_folder(tmp_path: Path) -> None:
    folder = tmp_path / "client"
    folder.mkdir()
    _client_folder(folder, SOURCE)
    sink = build_audit(
        audit_file=None,
        outbox_file=str(tmp_path / "audit" / "outbox.sqlite3"),
        client_dir=str(folder),
        ingest_url="https://papaia-audit:8443/v1/ingest",
        writer_name=SOURCE,
        source=SOURCE,
        copy=list[dict[str, Any]]().append,
    )
    assert sink.delivering


# -- the app -------------------------------------------------------------------


@pytest.mark.anyio
async def test_the_app_keeps_working_with_standard_error_alone(
    tmp_path: Path,
    keys: Keys,
    make_token: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = settings_for(tmp_path)
    write_allowlist(Path(settings.azp_allowlist_dir), ALLOWLIST)

    def serve_jwks(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=keys.jwks)

    app = create_app(settings, jwks_transport=httpx.MockTransport(serve_jwks))
    assert app.state.audit is not None and not app.state.audit.delivering
    with respx.mock(base_url=ESPOCRM, assert_all_called=False) as espocrm:
        espocrm.post("/api/v1/Note").respond(json={"id": "6560a1b2c3d4e5f6a"})
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://mcp.test"
            ) as client,
        ):
            response = await client.post(
                "/mcp",
                headers={
                    "authorization": f"Bearer {make_token()}",
                    "accept": "application/json, text/event-stream",
                    "content-type": "application/json",
                    "mcp-protocol-version": "2025-06-18",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "add_note",
                        "arguments": {
                            "parent_type": "Account",
                            "parent_id": "6560a1b2c3d4e5f60",
                            "text": "hello",
                        },
                    },
                },
            )
    assert response.status_code == 200
    assert "error" not in response.json()
    rows = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]
    assert [r["operation"] for r in rows] == ["add_note"]
