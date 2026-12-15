# espocrm-mcp-rbac

An MCP server that exposes [EspoCRM](https://www.espocrm.com/) to papaia over
**streamable HTTP**. Every request passes the papaia check chain of
`papaia-kit`; every tool then acts in EspoCRM **as the caller**, with the
caller's own token, so EspoCRM's ACL (roles, teams, ownership) decides what the
caller sees and may change. The server holds no EspoCRM credentials and applies
no access filter of its own.

```
┌──────────────┐  Bearer (aud=mcp-espocrm)  ┌──────────────────┐  X-Oidc-Token  ┌─────────┐
│ MCP client   │ ─────────────────────────▶ │ espocrm-mcp-rbac │ ─────────────▶ │ EspoCRM │
│ (chat relay, │                            │  check chain     │                │  ACL    │
│  flow, ...)  │                            └──────────────────┘                └─────────┘
└──────────────┘                                     │
                                                     ▼
                                       identity provider (JWKS)
```

## How it works

1. The client sends `Authorization: Bearer <token>` and, optionally,
   `X-Papaia-Correlation-Id`.
2. The kit's `CheckChain` checks the token once per HTTP request: signature
   against the JWKS, issuer, `typ`, expiry, audience `mcp-espocrm` (a single
   audience), the client (`azp`) against the allow list, the operation's
   effect against what the allow list released for that client, the identity
   kind, the role and the revocation list. The operation and its effect come
   from the JSON-RPC body (`tools/call` of a declared tool; every other MCP
   method is a read).
3. Role rule: a **person** needs the client role `espocrm-user` or
   `espocrm-admin`; a **service account** needs no role (the allow list decides).
4. The tool checks its arguments against the declared input schema
   (`additionalProperties: false` everywhere), then calls the EspoCRM REST API
   with `X-Oidc-Token: <the same token>` and `X-Papaia-Correlation-Id`.
5. EspoCRM signs the caller in from the token and enforces its own rights.
   `403` and `404` both become `forbidden_or_not_found`; nothing tells a hidden
   record from a missing one.

EspoCRM must have its OIDC sign-in enabled and accept the token header
(`ESPOCRM_TOKEN_HEADER`, default `X-Oidc-Token`).

## Tools

| Tool | Effect | EspoCRM |
|---|---|---|
| `find_account` | read | `GET Account` with `textFilter` |
| `get_account` | read | `GET Account/{id}` plus contacts and open opportunities |
| `find_contact` | read | `GET Contact` with `textFilter` |
| `list_activities` | read | meetings, calls, emails, tasks and posts of an account |
| `list_opportunities` | read | opportunities of an account or overall, open only by default |
| `add_note` | write | `POST Note` (type Post) on an account, contact, opportunity or case |
| `log_call` | write | `POST Call` on an account (Held if in the past, else Planned) |
| `create_task` | write | `POST Task` on an account, contact, opportunity or case |
| `describe_access` | read | the caller's own rights from `GET App/user` |
| `check_access` | check | up to 100 records, one record read each (`select=id`) |

`src/mcp_app/operations.json` is the declaration of these operations (name,
effect, retry, strict input and output schemas, data class). The server
registers exactly these tools; `exposes-entry.yaml` carries the same
operations for the platform catalog. Tests keep all three in step.

### describe_access

Answers `{scopes, as_of}` from the ACL table of the caller, never content.
Resource types: `account`, `contact`, `opportunity`, `case`, `note`, `call`,
`task`. `ids_or_pattern` reads:

| Pattern | Meaning (EspoCRM level) |
|---|---|
| `*` | every record (`all`, `yes`) |
| `team:*` | records of the caller's teams (`team`) |
| `own:*` | records assigned to or created by the caller (`own`) |
| `parent:*` | notes: readable where the parent record is readable |

A narrower pattern is listed only when it adds rights (`edit` maps to `write`).

### check_access

`read` reads each record as the caller. `write` and `delete` read the record
and compare the ACL level with ownership (`assignedUserId`,
`assignedUsersIds`, `createdById`) and teams (`teamsIds`). Notes are reported
as not writable or deletable (EspoCRM allows that to the author only, within a
time window). Results come back in the order asked.

## Personal area

Mein Bereich (papaia's `me-web`) shows what the CRM keeps about the signed-in
person. While `ME_TLS_DIR` is set, the server answers it on a second port
(`ME_PORT`, default 8443) over TLS, as the personal-area contract version 1
describes:

| Route | Answer |
|---|---|
| `GET /api/v1/me/settings` | the settings groups: none |
| `GET /api/v1/me/data/summary` | per category the number of the person's records, no content |
| `GET /api/v1/me/data/export` | the records as one JSON object (`espocrm.me-export/1`), built on every call; needs a sign-in at most 300 s old |

The person's records are those assigned to or created by them among accounts,
contacts, opportunities, calls and tasks, and the posts they wrote (notes). The
export holds the fields EspoCRM shows in its lists and detail views, at most
1000 records per category and 200 notes, 8 MiB and 8 s in all; a category cut
short says `truncated: true`, one EspoCRM does not let the person read says
`access: false`. The summary answers within 1.8 s (Mein Bereich waits 2 s); a
category that is not counted in time, or whose counting is switched off in
EspoCRM with 200 records or more, is left out and logged. There is no deletion
route: erasure is by request to the installation's data protection contact.

Every request passes the same check chain as a tool call, for a person with a
module role and the effect `read` (service accounts are refused), and only the
client `papaia-me` is admitted after it: the pairing `papaia-me` ->
`mcp-espocrm` with the effect `r`. EspoCRM is then read with the same token, so
its own rights decide every record; each note is read once more by id, because
EspoCRM's note list does not apply the access rules of the note's parent. Every
request writes one audit row (the chain writes the row of a request it
refuses). Answers carry `Cache-Control: no-store`; refusals are
`application/problem+json`: the chain's envelope, or `403 forbidden`,
`403 step_up_required` with `max_age`, `404 unknown_operation`,
`405 not_allowed_now`, `502 unreachable`.

`ME_TLS_DIR` is the folder the papaia platform PKI fills for the service
(`tls.crt`, `tls.key`, `generation`), mounted read-only. The server waits for
the certificate at start, and a changed `generation` serves the renewed
certificate to new connections without a restart.

## Meine Aufgaben

papaia's list "Meine Aufgaben" (the overview of Mein Bereich, and Studio and Flow
once they collect from add-ons) reads the person's open CRM tasks from two routes
on the MCP port, in the form of the kit's task contract (`contract/tasks.md`,
`papaia.task-item/1`):

| Route | Answer |
|---|---|
| `GET /api/v1/me/tasks` | `{"format": "papaia.task-item/1", "tasks": [...]}`, at most 2000 items |
| `GET /api/v1/me/tasks/summary` | `{"open", "overdue", "revision"}`; `revision` changes whenever the list changes |

A task is listed while its status is neither Completed nor Canceled (Not
Started, Started and Deferred are open) and it is assigned to the person
(EspoCRM's filter "only my": the assigned user, or one of the assigned users
where the entity has several). Calls and meetings are not tasks. EspoCRM is
read with the person's own token, so its rights decide. Each item carries:

| Field | Value |
|---|---|
| `id`, `source`, `kind` | `espocrm:task:<id>`, `espocrm`, `crm_task` |
| `title` | the task's name, one line, at most 200 characters, the same in German and English |
| `due_at` | `dateEnd` (UTC); for an all-day task the start of `dateEndDate` in UTC |
| `created_at` | `createdAt` (UTC) |
| `subject` | the name of the parent record (account, contact, ...), name only |
| `href` | `/`, the CRM's start page: EspoCRM opens a record only by a URL fragment (`/#Task/view/<id>`), which an item's `href` cannot carry |
| `ref` | `{"task_id": "<id>"}` |

`overdue` counts the tasks whose due time has passed, an all-day task from the
day after its due date on. Both routes answer within 4 s (the collector waits 5 s)
or with `502 unreachable`.

**Who may call.** The same check chain as a tool call, for a person with a
module role and the effect `read` (service accounts are refused), and only the
clients in `TASK_CLIENTS` (default `papaia-me`, which needs the pairing
`papaia-me` -> `mcp-espocrm` with the effect `r`). The task contract allows a
client that reads these routes no other route of the audience: a task client
other than `papaia-me` gets 403 on `/mcp` (every message) and on the personal
area, and `papaia-me` may call no tool but `describe_access`, which Mein Bereich
shows under "My connections". Every request writes one audit row (`list_tasks`,
`list_tasks_summary`). The add-on declares the two routes in a catalog entry of
their own (`kind: rest`, address on the MCP port without `/mcp`), so the kit's
collector finds them.

## Errors and audit

Every refused or failed tool call is a JSON-RPC error whose `data` is the
kit's `error.v1` envelope (`PK-ACCESS-001`, `PK-INPUT-001`,
`PK-UPSTREAM-001`, `PK-CONTRACT-001`, ...) with the correlation id. A request
the chain refuses gets HTTP 401 or 403 with `application/problem+json`.

Audit rows (`papaia.audit/1`) are written for every write, every call under a
service account, every refusal, every request of the personal area and the task
routes, and every language change (below). Rows carry identifiers only. Tokens,
arguments, search texts and record content never reach a log line, an audit row
or an error.

Each row goes two ways:

- **Delivery to `papaia-audit`** (contract `audit.md` of `papaia-kit`): the
  kit's `FileAuditWriter` commits the row to an outbox in a SQLite file of its
  own (`AUDIT_OUTBOX_FILE`, on a persistent volume) right after EspoCRM
  answered, and one delivery thread sends the outbox in order to
  `AUDIT_INGEST_URL` over mutual TLS with the source certificate the core
  issues into its client folder (`AUDIT_CLIENT_DIR` with `client.crt`,
  `client.key`, `ca.crt`; mount the folder, a renewed certificate is used
  without a restart). Rows are deleted only after `papaia-audit` acknowledged
  them; while it is unreachable the outbox grows and the server keeps working.
  `papaia-audit` takes the source from the certificate and accepts only rows
  whose writer is that source or starts with `<source>/`, so `AUDIT_WRITER`
  must start with `AUDIT_SOURCE` (`mcp-espocrm`); otherwise delivery stays off.
  A row `papaia-audit` refuses for good is set aside in the outbox file and a
  marker row without its content takes its place, so it does not hold back the
  later ones; at most three in an hour, then the outbox waits for the operator
  (`papaia-kit audit status|quarantine <file>`). While the platform is being
  updated nothing is set aside, if the server sees the update: mount the core's
  `state/` folder read-only and name it in `PAPAIA_HALT_DIR`; without it the
  kit logs `no_update_signal` once.
- **A copy** as JSON lines to `AUDIT_FILE` or standard error, always.

Without `AUDIT_OUTBOX_FILE` and `AUDIT_CLIENT_DIR`, or when the outbox or the
certificate cannot be used (for example a key the service user cannot read),
the server runs with the copy alone and logs one warning at start.

## Language of Mein Bereich

With `PREFS_URL` set, the language a person chose in Mein Bereich is applied to
their EspoCRM preferences (`Preferences.language`). On the first call of a
person in the process (a tool or the personal area), and again after
`PREFS_RECHECK_SECONDS`, the server exchanges the person's token for the
audience `papaia-prefs` with the kit's exchange client (`PREFS_CLIENT_ID`,
secret from `PREFS_CLIENT_SECRET_FILE`, realm token endpoint
`PREFS_TOKEN_ENDPOINT`, by default derived from `OIDC_JWKS_URL`), reads
`GET /api/v1/preferences/me` and compares the record's etag with the last one
applied for the person. A changed `locale` sets `de_DE` (`de`) or `en_US`
(`en`) with the person's own token, as every tool call does; `browser` sets
nothing. One audit row (`apply_language`, field name only) is written per
write. This runs in the background and never delays or fails the call that
started it; a failure is logged by reason and retried in the next window.

The tokens this server receives carry the calling client as `azp` (the chat
relay, the workplace, Mein Bereich). `papaia-kit` exchanges such a token only
for a registered audience whose client has the token exchange; 0.4.0 registers
`mcp-espocrm` as an audience without it. Until the kit's name register and the
realm allow it, the server logs at start that the language is not applied and
runs without it.

EspoCRM blocks a client address after more than ten failed sign-ins within a
minute. A subject that EspoCRM answered `401` for is therefore refused by this
server itself for `ESPOCRM_REFUSAL_TTL` seconds (default 60).

## Configuration

All settings are environment variables (or `src/.env`); see
[`src/.env.example`](src/.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `OIDC_ISSUER` | required | issuer of the tokens (https) |
| `OIDC_JWKS_URL` | required | key set of the issuer |
| `OIDC_JWKS_TIMEOUT` | `5` | seconds |
| `AUTHZ_AUDIENCE` | `mcp-espocrm` | the audience the tokens must carry |
| `AUTHZ_TRUST` | `addon` | trust level of the server in the check chain |
| `AZP_ALLOWLIST_DIR` | `/run/papaia/azp` | folder holding `azp-allowlist.json` |
| `AUTHZ_REVOCATIONS_FILE` | unset | revocation list of the platform |
| `AUTHZ_REVOCATIONS_DISABLED` | `false` | local tests only, see below |
| `AUTHZ_UPSTREAM_ORIGINS` | `{}` | JSON: browser origins per client |
| `AUDIT_WRITER` | `mcp-espocrm/espocrm-mcp` | writer name of the audit rows |
| `AUDIT_FILE` | unset (stderr) | file for the copy of the audit rows |
| `AUDIT_OUTBOX_FILE` | unset | absolute path of the outbox, e.g. `/var/lib/espocrm-mcp/audit/outbox.sqlite3` |
| `AUDIT_CLIENT_DIR` | unset | folder with `client.crt`, `client.key`, `ca.crt` of the audit source |
| `AUDIT_INGEST_URL` | `https://papaia-audit:8443/v1/ingest` | ingest of `papaia-audit` (https only) |
| `PAPAIA_HALT_DIR` | unset | read-only mount of the core's `state/` folder; tells the outbox that the platform is being updated |
| `AUDIT_SOURCE` | `mcp-espocrm` | source named in the client certificate |
| `PREFS_URL` | unset (off) | `prefs` service, e.g. `http://prefs:8080` |
| `PREFS_TOKEN_ENDPOINT` | derived from `OIDC_JWKS_URL` | token endpoint of the realm |
| `PREFS_CLIENT_ID` | `mcp-espocrm` | client that exchanges the person's token |
| `PREFS_CLIENT_SECRET_FILE` | unset | file holding that client's secret |
| `PREFS_TIMEOUT` | `5` | seconds per exchange and prefs request |
| `PREFS_RECHECK_SECONDS` | `3600` | seconds before a person's preferences are read again |
| `ESPOCRM_URL` | `http://espocrm:8080` | EspoCRM inside the network |
| `ESPOCRM_PUBLIC_URL` | unset | browser address, for the link of `get_account` |
| `ESPOCRM_TOKEN_HEADER` | `X-Oidc-Token` | header EspoCRM reads the token from |
| `ESPOCRM_HTTP_TIMEOUT` | `20` | seconds |
| `ESPOCRM_REFUSAL_TTL` | `60` | seconds an unknown subject is refused |
| `MCP_HOST` / `MCP_PORT` / `MCP_PATH` | `0.0.0.0` / `8000` / `/mcp` | listener |
| `MCP_MAX_BODY_BYTES` | `1048576` | largest request body |
| `ME_TLS_DIR` | unset | folder with `tls.crt`, `tls.key` and `generation`; unset: no personal area |
| `ME_PORT` | `8443` | TLS port of the personal area; must differ from `MCP_PORT` |
| `TASK_CLIENTS` | `papaia-me` | clients that may read the task routes, comma-separated |
| `LOG_LEVEL` | `INFO` | |

**Allow list.** The papaia core writes
`$PAPAIA_CONFIG_DIR/security/addon-azp/mcp-espocrm/azp-allowlist.json`; mount
that **folder** read-only at `AZP_ALLOWLIST_DIR` (a single-file mount would
keep the old content after the core replaces the file). The file is read again
whenever it changes. A missing or invalid file refuses every request. The chat
reaches this server through `papaia-chat-relay`; an example is
[`docker/azp-allowlist.example.json`](docker/azp-allowlist.example.json).

**Revocations.** Production needs `AUTHZ_REVOCATIONS_FILE`. The server refuses
to start without either the file or `AUTHZ_REVOCATIONS_DISABLED=true`; the
latter is meant for local tests and logs a warning at every start.

## Running

```bash
cd src
uv sync
cp .env.example .env      # adjust
uv run python main.py
```

Container:

```bash
docker build -f docker/Dockerfile -t papaia-espocrm-mcp:0.1.0-dev .
docker compose -f docker/docker-compose.yml up -d
```

The image runs as uid 10001 and works with a read-only root file system; the
audit outbox needs a volume at `/var/lib/espocrm-mcp`.

Each release publishes `ghcr.io/fidonis/espocrm-mcp-rbac:<version>` for
`linux/amd64` and `linux/arm64` with SBOM and provenance. Pin the digest; its
keyless signature is checked with:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/Fidonis/espocrm-mcp-rbac/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/fidonis/espocrm-mcp-rbac@sha256:<digest>
```

`GET /health` (and `/healthz`) answer `{"status": "ok"}` without a token.

## Development

```bash
cd src
uv sync
uv run ruff check .. && uv run ruff format --check ..
uv run mypy . ../tests
uv run pytest
```

The tests sign tokens with a key generated for the run, serve the JWKS from an
in-process transport and mock EspoCRM with `respx`; they need no network.

`papaia-kit` is vendored under `vendor/papaia-kit/` and pinned with its SHA-256
in [`kit.lock`](kit.lock) and `src/uv.lock`.

## Layout

```
exposes-entry.yaml         # catalog entry espocrm.crm
kit.lock                   # vendored papaia-kit, version and SHA-256
vendor/papaia-kit/         # the kit's release wheel
docker/                    # Dockerfile, compose file, examples
src/
  main.py                  # entry point (uvicorn)
  config.py                # settings
  auth/                    # check chain wiring, audit rows, refusal memory
  espocrm/                 # REST client and the operations' field mapping
  mcp_app/                 # FastMCP app, middleware, tools, declaration, errors,
                           # personal area (personal.py), task routes (tasks.py),
                           # language (language.py)
tests/
```

## License

MIT, see [LICENSE](LICENSE). Trademarks: see [TRADEMARK.md](TRADEMARK.md).
