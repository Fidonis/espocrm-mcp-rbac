# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-16

The first release with an image: the image of 0.1.0 was never published,
because its build failed.

### Security

- The image raises `login.defs` and `passwd` to exactly 1:4.17.5-0+deb13u1
  (CVE-2026-150246). The Debian archive no longer carries the version 0.1.0
  pinned, so its image could not be built.

### Added

- CI builds the image for both platforms without a layer cache and starts it.

## [0.1.0] - 2026-12-15

First release.

### Added

- MCP server for EspoCRM behind the papaia check chain (`papaia-kit` 0.4.0):
  issuer, audience `mcp-espocrm`, client allow list read from
  `AZP_ALLOWLIST_DIR`, effect release, roles `espocrm-user` / `espocrm-admin`
  for persons, no role for service accounts, revocation list.
- Every call acts in EspoCRM as the caller (`X-Oidc-Token`); EspoCRM's ACL
  decides. Correlation id passed on as `X-Papaia-Correlation-Id`.
- Read tools `find_account`, `get_account`, `find_contact`, `list_activities`,
  `list_opportunities`; write tools `add_note`, `log_call`, `create_task`;
  standard operations `describe_access` and `check_access`.
- Declared operations (`src/mcp_app/operations.json`) with strict input and
  output schemas; catalog entry `exposes-entry.yaml` (`espocrm.crm`).
- Errors as the kit's `error.v1` envelope; `papaia.audit/1` rows for writes,
  service-account calls and refusals.
- 60-second refusal memory for subjects EspoCRM does not know.
- Personal area for Mein Bereich (personal-area contract version 1) on its own
  TLS port (`ME_TLS_DIR`, `ME_PORT`): settings, summary and export of the
  records a person is assigned to or created, behind the check chain for
  persons, for the client `papaia-me` only, one audit row per request; the
  export needs a sign-in at most 300 s old. The certificate of the platform PKI
  is renewed without a restart.
- Task routes for "Meine Aufgaben" (papaia-kit `contract/tasks.md`) on the
  MCP port (#5): `GET /api/v1/me/tasks` lists the open EspoCRM tasks assigned
  to the calling person (status neither Completed nor Canceled) as
  `papaia.task-item/1` items (`source: espocrm`, `kind: crm_task`), read with
  the person's own token; `GET /api/v1/me/tasks/summary` answers `open`,
  `overdue` and `revision`. Persons with a module role only, for the clients
  in `TASK_CLIENTS` (default `papaia-me`); one audit row per request. A task
  client other than `papaia-me` gets 403 on the tool route and the personal
  area, and `papaia-me` may call no tool but `describe_access`.
- Container image (non-root uid 10001, read-only root file system), `/health`;
  published for `linux/amd64` and `linux/arm64` with SBOM and provenance, the
  digest signed keyless with cosign.
- Audit rows are delivered to `papaia-audit` through the kit's outbox
  (`FileAuditWriter`, `AUDIT_OUTBOX_FILE`) over mutual TLS with the source
  certificate in `AUDIT_CLIENT_DIR`; standard error (or `AUDIT_FILE`) keeps a
  copy, and without the settings the server runs with the copy alone (#2). The
  default `AUDIT_WRITER` is `mcp-espocrm/espocrm-mcp`, after the source name
  `papaia-audit` takes from the certificate. A row `papaia-audit` refuses for
  good is set aside and a marker takes its place, so it does not hold back
  later rows; with `PAPAIA_HALT_DIR` nothing is set aside while the platform is
  being updated.
- The language of Mein Bereich is applied to the person's EspoCRM preferences
  with the person's own token, opt-in with `PREFS_URL`; one audit row per
  change (#3). It has no effect yet: the name register of the kit grants
  `mcp-espocrm` no token exchange.

[Unreleased]: https://github.com/Fidonis/espocrm-mcp-rbac/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Fidonis/espocrm-mcp-rbac/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Fidonis/espocrm-mcp-rbac/releases/tag/v0.1.0
