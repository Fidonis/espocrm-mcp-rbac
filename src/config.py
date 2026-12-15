"""Application settings loaded from the environment (or a ``.env`` file next to this one)."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SRC_DIR = Path(__file__).resolve().parent
# A client (azp) name as the platform's naming register spells it.
_CLIENT_NAME = re.compile(r"[a-z][a-z0-9_-]{0,62}")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(_SRC_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Identity provider: the issuer exactly as in the tokens' `iss`, and the
    # address the server fetches the realm keys from (inside the platform
    # network this is usually not the public issuer host).
    oidc_issuer: str = Field(min_length=1)
    oidc_jwks_url: str = Field(min_length=1)
    oidc_jwks_timeout: float = Field(default=5.0, gt=0, le=10)
    # CA bundle that verifies the key set address (a platform with its own CA);
    # empty: the system bundle. SSL_CERT_FILE is read as well, because the
    # fetch ignores the environment's proxy and TLS variables otherwise.
    oidc_ca_file: str = Field(
        default="", validation_alias=AliasChoices("OIDC_CA_FILE", "SSL_CERT_FILE")
    )

    # Check chain (papaia_kit.authz)
    authz_audience: str = "mcp-espocrm"
    # `addon` for a server outside the suite (the chat reaches it through the
    # core chat relay); `platform` only for a server of the suite.
    authz_trust: str = "addon"
    # Folder the core mounts read-only; it holds azp-allowlist.json, which is
    # replaced by rename and read again whenever it changes.
    azp_allowlist_dir: str = "/run/papaia/azp"
    # Writer name of this server's papaia.audit/1 rows.
    audit_writer: str = "mcp-espocrm/espocrm-mcp"
    # Upstream origins of the chain holder as published in the platform
    # catalog, as JSON, e.g. {"papaia-data": ["papaia-studio-gateway"]}.
    authz_upstream_origins: str = "{}"
    # Revocation list (step 5 of the chain). Production mounts the list of the
    # core's security state and sets AUTHZ_REVOCATIONS_FILE. A local test
    # without that list sets AUTHZ_REVOCATIONS_DISABLED=true; the server then
    # logs a warning at start. Neither set: the server does not start.
    authz_revocations_file: str | None = None
    authz_revocations_disabled: bool = False

    # Audit rows (papaia.audit/1): one JSON document per line, appended to this
    # file; unset writes them to standard error. This copy is always written.
    audit_file: str | None = None
    # Delivery to papaia-audit (contract/audit.md of the kit): the kit's outbox in
    # a SQLite file on a persistent volume, sent over mutual TLS with the source
    # certificate the core issues into its client folder (client.crt, client.key,
    # ca.crt). Both unset: the rows reach the copy above only, with one warning.
    audit_outbox_file: str | None = None
    audit_client_dir: str | None = None
    audit_ingest_url: str = "https://papaia-audit:8443/v1/ingest"
    # The source named in the client certificate; papaia-audit accepts a row only
    # when its writer is this source or starts with "<source>/".
    audit_source: str = "mcp-espocrm"

    # Language of Mein Bereich (prefs) applied to the person's EspoCRM
    # preferences. Unset PREFS_URL: off. The person's token is exchanged for the
    # audience papaia-prefs with the kit's exchange client.
    prefs_url: str | None = None
    # Token endpoint of the realm; unset: derived from OIDC_JWKS_URL.
    prefs_token_endpoint: str | None = None
    prefs_client_id: str = "mcp-espocrm"
    # File holding the client secret of PREFS_CLIENT_ID (never the secret itself
    # in the environment).
    prefs_client_secret_file: str | None = None
    prefs_timeout: float = Field(default=5.0, gt=0, le=30)
    # Seconds after which a person's preferences are read again; the first call
    # of a person in this process always reads them.
    prefs_recheck_seconds: float = Field(default=3600.0, ge=0)

    # EspoCRM
    espocrm_url: str = "http://espocrm:8080"
    # Public address of the EspoCRM web interface, used only for the `link`
    # field of get_account. Unset: `link` is null.
    espocrm_public_url: str | None = None
    espocrm_token_header: str = "X-Oidc-Token"
    espocrm_http_timeout: float = Field(default=20.0, gt=0)
    # Seconds a subject that EspoCRM answered 401 for is refused by this server
    # itself, so that repeated calls cannot trip EspoCRM's sign-in lockout.
    espocrm_refusal_ttl: float = Field(default=60.0, ge=1)

    # MCP server
    mcp_host: str = "0.0.0.0"
    mcp_port: int = 8000
    mcp_path: str = "/mcp"
    # Largest MCP request body the server reads before the check chain.
    mcp_max_body_bytes: int = Field(default=1_048_576, gt=0)

    # Personal area of Mein Bereich (personal-area contract version 1): a TLS
    # listener on its own port with the server certificate of the platform PKI.
    # The folder holds tls.crt, tls.key and generation; empty: no listener.
    me_tls_dir: str | None = None
    me_port: int = Field(default=8443, ge=1024, le=65535)

    # Task routes for "Meine Aufgaben" (GET /api/v1/me/tasks and /summary on the MCP
    # port): the clients that may read them, comma-separated. A client named here
    # other than papaia-me may read no other route of the audience.
    task_clients: str = "papaia-me"

    # Logging
    log_level: str = "INFO"

    @field_validator(
        "authz_revocations_file",
        "audit_file",
        "audit_outbox_file",
        "audit_client_dir",
        "espocrm_public_url",
        "me_tls_dir",
        "prefs_url",
        "prefs_token_endpoint",
        "prefs_client_secret_file",
        mode="before",
    )
    @classmethod
    def _empty_means_unset(cls, value: Any) -> Any:
        # Compose renders an unset variable as an empty string.
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("espocrm_url", "espocrm_public_url", "prefs_url")
    @classmethod
    def _no_trailing_slash(cls, value: str | None) -> str | None:
        return value.rstrip("/") if value else value

    @model_validator(mode="after")
    def _revocations_decided(self) -> Settings:
        if self.authz_revocations_file is None and not self.authz_revocations_disabled:
            raise ValueError(
                "set AUTHZ_REVOCATIONS_FILE (production) or AUTHZ_REVOCATIONS_DISABLED=true "
                "(local test only)"
            )
        return self

    @field_validator("task_clients")
    @classmethod
    def _client_names(cls, value: str) -> str:
        for name in (part.strip() for part in value.split(",")):
            if name and not _CLIENT_NAME.fullmatch(name):
                raise ValueError("TASK_CLIENTS must list client names, comma-separated")
        return value

    @model_validator(mode="after")
    def _ports_differ(self) -> Settings:
        if self.me_tls_dir is not None and self.me_port == self.mcp_port:
            raise ValueError("ME_PORT must differ from MCP_PORT")
        return self

    def upstream_origins(self) -> dict[str, list[str]]:
        """``AUTHZ_UPSTREAM_ORIGINS`` as a mapping; the kit validates the content."""
        data = json.loads(self.authz_upstream_origins or "{}")
        if not isinstance(data, dict):
            raise ValueError("AUTHZ_UPSTREAM_ORIGINS must be a JSON object")
        return {str(k): list(v) for k, v in data.items()}

    @property
    def token_endpoint(self) -> str:
        """``PREFS_TOKEN_ENDPOINT``, or the realm's token endpoint next to its key set."""
        if self.prefs_token_endpoint:
            return self.prefs_token_endpoint
        base, _, last = self.oidc_jwks_url.rstrip("/").rpartition("/")
        return f"{base}/token" if last == "certs" else ""

    @property
    def task_client_set(self) -> frozenset[str]:
        """``TASK_CLIENTS`` as a set of client names."""
        return frozenset(part.strip() for part in self.task_clients.split(",") if part.strip())

    @property
    def allowlist_file(self) -> Path:
        return Path(self.azp_allowlist_dir) / "azp-allowlist.json"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached singleton settings instance."""
    return Settings()  # type: ignore[call-arg]
