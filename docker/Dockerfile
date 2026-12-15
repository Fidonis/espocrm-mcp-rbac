# syntax=docker/dockerfile:1

# Base images are pinned by the digest of their multi-platform index, so a
# rebuild gets exactly the scanned packages. Raise a digest deliberately (and
# scan the result) when the base image publishes security fixes.
# python:3.12-slim = Python 3.12.16 on Debian 13.8 (trixie).

# ---- builder: install the locked dependencies into an isolated venv ----
FROM docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

# Pinned uv release so dependency installation is reproducible across rebuilds.
COPY --from=ghcr.io/astral-sh/uv:0.9.24@sha256:816fdce3387ed2142e37d2e56e1b1b97ccc1ea87731ba199dc8a25c04e4997c5 /uv /usr/local/bin/uv

ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1

WORKDIR /build

# The vendored kit wheel is a path source of src/pyproject.toml (../vendor);
# uv checks it against the SHA-256 in src/uv.lock.
COPY vendor/ vendor/
COPY src/pyproject.toml src/uv.lock src/

# --frozen fails the build if uv.lock is out of sync with pyproject.toml.
RUN cd src && uv sync --frozen --no-dev --no-install-project

# ---- runtime: the venv and the application code, nothing else ----
FROM docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

# No .pyc files at runtime (the venv is compiled in the builder), unbuffered
# output: the container runs with a read-only root file system.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH"

# Debian security fixes the base image does not carry yet, each raised to
# exactly the fixed version (nothing else is upgraded):
#   libzstd1                 1.5.7+dfsg-1+deb13u1  CVE-2026-124851
#   libssl3t64               3.5.10-1~deb13u1      CVE-2026-107494, CVE-2026-124709 (DSA-6682-1)
#   openssl                  3.5.10-1~deb13u1      CVE-2026-107494, CVE-2026-124709 (DSA-6682-1)
#   openssl-provider-legacy  3.5.10-1~deb13u1      CVE-2026-107494, CVE-2026-124709 (DSA-6682-1)
#   libc6                    2.41-12+deb13u6       CVE-2026-136270 and seven lower glibc CVEs
#   libc-bin                 2.41-12+deb13u6       CVE-2026-136270 and seven lower glibc CVEs
#   login.defs               1:4.17.5-0+deb13u1    CVE-2026-135901, CVE-2026-150246
#   passwd                   1:4.17.5-0+deb13u1    CVE-2026-135901, CVE-2026-150246
# Drop a line once the python:3.12-slim base ships the version itself.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        libzstd1=1.5.7+dfsg-1+deb13u1 \
        libssl3t64=3.5.10-1~deb13u1 \
        openssl=3.5.10-1~deb13u1 \
        openssl-provider-legacy=3.5.10-1~deb13u1 \
        libc6=2.41-12+deb13u6 \
        libc-bin=2.41-12+deb13u6 \
        login.defs=1:4.17.5-0+deb13u1 \
        passwd=1:4.17.5-0+deb13u1 \
    && rm -rf /var/lib/apt/lists/*

# The server needs no root capabilities; USER names the ids as numbers so a
# runtime can tell that the user is not root.
RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/espocrm-mcp

# Persistent state: the audit outbox lives below this folder on a volume, which
# takes the folder's owner when it is first created.
VOLUME ["/var/lib/espocrm-mcp"]

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY src/auth/ /app/auth/
COPY src/espocrm/ /app/espocrm/
COPY src/mcp_app/ /app/mcp_app/
COPY src/config.py src/main.py /app/

USER 10001:10001

LABEL org.opencontainers.image.title="espocrm-mcp-rbac" \
      org.opencontainers.image.description="MCP server exposing EspoCRM behind the papaia check chain, with per-user EspoCRM rights" \
      org.opencontainers.image.version="0.1.1" \
      org.opencontainers.image.source="https://github.com/Fidonis/espocrm-mcp-rbac" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Fidonis"

# 8000: MCP (behind the check chain); 8443: the personal area for Mein Bereich (TLS,
# only while ME_TLS_DIR is set).
EXPOSE 8000 8443

# /health needs no token. sh -c lets the check read MCP_PORT at runtime.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["sh", "-c", "python -c 'import urllib.request,os,sys; sys.exit(0 if urllib.request.urlopen(\"http://localhost:\"+os.environ.get(\"MCP_PORT\",\"8000\")+\"/health\",timeout=3).status==200 else 1)'"]

CMD ["python", "main.py"]
