"""Application entry point.

Run from inside ``src/`` (which is the uv project root):

    uv run python main.py
"""

from __future__ import annotations

import logging
import threading

import uvicorn

from config import get_settings
from mcp_app import personal
from mcp_app.server import create_app


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)-8s %(name)s - %(message)s",
    )
    # httpx and httpcore request lines are silenced in create_app, at every level.


def main() -> None:
    settings = get_settings()
    _configure_logging(settings.log_level)
    log = logging.getLogger("espocrm-rbac")
    log.info(
        "Starting espocrm-mcp-rbac on %s:%d (mcp path=%s)",
        settings.mcp_host,
        settings.mcp_port,
        settings.mcp_path,
    )
    app = create_app(settings)
    if app.state.audit is not None:
        # The one delivery loop of the outbox; a daemon thread like the listener.
        app.state.audit.start()
    if settings.me_tls_dir is not None:
        # The personal area for Mein Bereich, TLS on its own port. A thread, so
        # that signals stay with the MCP server; the process ends with it.
        threading.Thread(
            target=personal.serve,
            args=(app.state.personal_area, settings),
            name="personal-area",
            daemon=True,
        ).start()
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level=settings.log_level.lower(),
        access_log=False,
        server_header=False,
    )


if __name__ == "__main__":
    main()
