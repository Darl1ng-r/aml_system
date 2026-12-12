# Multi-Stage Hardened Production Dockerfile for AML Platform Gateway (Section 11)
# =================================================================================
# - Minimal Debian Bookworm slim runtime (see Dockerfile.distroless for zero-shell variant)
# - Strict non-root numeric UID/GID 10001:10001 with /usr/sbin/nologin
# - Strips pip/setuptools/wheel & removes all SUID/SGID bits from runtime filesystem
# - Root-owned read-only /app tree compatible with readOnlyRootFilesystem: true
# - Shell-less pure-Python entrypoint & HEALTHCHECK (zero curl/bash in runtime)

# Stage 1: Python Build & Dependencies
FROM python:3.11-slim-bookworm AS builder

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
WORKDIR /build

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Track latest Debian Bookworm security patches (hard-pinning breaks builds when deb12 security updates supersede older point versions)
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --prefix=/install --no-cache-dir -r requirements.txt \
    && find /install -type d -name "__pycache__" -prune -exec rm -rf {} +

# Stage 2: Deterministic Frontend Asset Minification & Content-Hashing (Zero Node in runtime)
FROM node:20.18-bookworm-slim AS assets

WORKDIR /assets

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY scripts/build_frontend_assets.mjs scripts/lucide-icons-subset.json ./scripts/
COPY static ./static
RUN node scripts/build_frontend_assets.mjs

# Stage 3: Hardened Minimal Runtime Container (P1-05, P1-14, P3-01, P3-07, Section 11)
FROM python:3.11-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="AML Sentinel API & Workers" \
      org.opencontainers.image.description="Hardened minimal non-root AML compliance platform runtime" \
      org.opencontainers.image.vendor="AML Sentinel" \
      org.opencontainers.image.source="https://github.com/aml-sentinel/aml-system" \
      org.opencontainers.image.licenses="Proprietary"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/install/bin:$PATH" \
    PYTHONPATH="/install/lib/python3.11/site-packages:/app" \
    PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus_multiproc \
    PORT=8000 \
    WEB_CONCURRENCY=2 \
    TRUSTED_PROXY_CIDRS=127.0.0.1

# Minimal runtime libs + Debian security patches + unprivileged user 10001:10001 (/usr/sbin/nologin) + strip SUID/SGID & pip
# hadolint ignore=DL3005,DL3008
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    libpq5 \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip setuptools wheel 2>/dev/null || true \
    && rm -rf /usr/local/lib/python3.11/ensurepip \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true \
    && groupadd -g 10001 appgroup \
    && useradd -u 10001 -g appgroup -s /usr/sbin/nologin -M appuser \
    && mkdir -p /tmp/prometheus_multiproc \
    && chown -R 10001:10001 /tmp/prometheus_multiproc \
    && chmod 0700 /tmp/prometheus_multiproc

COPY --from=builder --chown=root:root /install /install
# Root-owned read-only application code (UID 10001 cannot modify source files at runtime)
COPY --chown=root:root . /app
# Overlay deterministically built tree-shaken icons & content-hashed minified assets
COPY --from=assets --chown=root:root /assets/static/lucide.min.js /app/static/lucide.min.js
COPY --from=assets --chown=root:root /assets/static/dist /app/static/dist

# Numeric UID:GID satisfies both rootless container runtimes and Kubernetes PSS `restricted`
USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "/app/scripts/container_entrypoint.py", "--healthcheck"]

# Hardened Uvicorn launch (--proxy-headers --no-server-header --limit-concurrency --limit-max-requests) via pure-Python entrypoint
CMD ["python", "/app/scripts/container_entrypoint.py"]
