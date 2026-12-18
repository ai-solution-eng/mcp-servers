# blender-mcp — headless Blender MCP server (MCP 2.0 streamable-HTTP + SSE,
# API-key auth, health, opt-in /metrics).
#
# Two-container pod: this server talks JSON-over-TCP to the unmodified upstream
# add-on in the `blender` sidecar container on 127.0.0.1:9876 (loopback only;
# the add-on has no auth and can execute Python in Blender — see
# blender/README.md). Build & push from the repo root:
#   docker buildx build -t ghcr.io/ai-solution-eng/blender-mcp:v0.1.0 . --push
# NOTE: pin the base image by digest for production builds; this tag moves.
FROM ghcr.io/astral-sh/uv:python3.14-trixie-slim@sha256:da0f1f04404173d7d2fa158112e09624d5a80262efa86c89882b68389dfd44eb

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOME=/app

WORKDIR ${APP_HOME}

# OS CA certificates only: the uv base omits them. The server makes no
# public-internet calls by design: it dials BLENDER_HOST:BLENDER_PORT on
# loopback and, only when renderStorage is enabled, the operator-configured
# in-cluster S3 endpoint (BLENDER_MCP_S3_ENDPOINT). ca-certificates keeps TLS
# verification sane for that endpoint (and if anything else ever changes). The
# unprivileged user (uid 10001) and /data mirror the chart's securityContext
# (runAsUser/runAsGroup/fsGroup 10001) and the PVC mount point.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home blender \
    && mkdir -p /data && chown blender:blender /data

# Install deps and the local package as SEPARATE layers (SQLhandler build-speed
# fix, fleet-wide): the dependency wheels live in a layer keyed ONLY on the
# manifest (pyproject.toml — this project declares no readme field and
# .dockerignore excludes README.md, so nothing else belongs in this COPY), so a
# code-only release rebuilds the cheap COPY/install layers instead of
# re-resolving + re-downloading every dependency. The list below is the explicit
# expansion of pyproject [project].dependencies (there are no extras) — keep the
# two in sync. `mcp` pulls mcp.types/server transitively; the build gate at the
# bottom imports mcp, starlette and uvicorn so a missing wheel fails the build,
# not the pod.
COPY pyproject.toml ./

RUN uv pip install --system "mcp>=2.0.0" "starlette>=0.40.0" "uvicorn>=0.27.0" "boto3>=1.34.0"

# App code + assets (cheap layers, keyed on the source files themselves).
# The src layout ships as a whole: src/blender_mcp/ is the package the console
# script (blender_mcp.server:main) imports from site-packages. The fleet-
# hardlinked mcp_auth.py stays a top-level py-module at the repo root, and
# mcp_fleet_common/ is the vendored fleet package (health, metrics, audit,
# namespace_policy) that installs as its own top-level package. The non-editable
# `uv pip install --system --no-deps .` silently omits a declared module/package
# whose file is not in the context, so all three COPYs are required — a missing
# one makes the installed console script crash-loop at startup (ModuleNotFoundError).
COPY src/ ./src/
COPY mcp_auth.py ./
COPY mcp_fleet_common/ ./mcp_fleet_common/
RUN chmod -R a+rX /app || true

# The local package installs --no-deps: every dependency is present by
# construction from the manifest-keyed layer above.
RUN uv pip install --system --no-deps .

# Sanity gate (build-time, cheap): the INSTALLED code must import with zero
# dependency resolution. cd /tmp is LOAD-BEARING, not cosmetic: run from
# WORKDIR /app, python puts /app first on sys.path, so a top-level module sitting
# in the build context (/app/mcp_auth.py) would satisfy the import even when the
# WHEEL does not ship it — the gate would pass while the installed console script
# crash-looped in the pod. From /tmp every name below resolves out of
# site-packages. Imports the console-script entry module (blender_mcp.server)
# plus every shipped module/package and the direct dependencies; catches "dep
# added to pyproject but not to the RUN above" drift in the build log instead of
# as a ModuleNotFoundError crash-loop in the pod.
RUN cd /tmp && python -c "from blender_mcp import server, blender_client, code_guard, render_storage; import boto3; import mcp_auth, mcp_fleet_common, mcp, starlette, uvicorn; from importlib.metadata import version; print('blender-mcp', version('blender-mcp'), 'imports clean')"

# Runs as non-root uid 10001 (chart: runAsNonRoot/runAsUser/runAsGroup, read-only
# rootfs). Writable paths are the chart's /data PVC (fsGroup 10001) and /tmp
# (emptyDir); HOME is /tmp in the chart. The server creates /data/scenes,
# /data/renders and /data/.tmp lazily and must not require /data at import time.
USER 10001

EXPOSE 9104

# Both transports on one port: streamable-HTTP at /mcp (fleet default, stateless
# JSON responses) and SSE at /mcp for legacy clients. --host 0.0.0.0 is required
# inside the pod; the Service/gateway is the exposure boundary and the API key is
# mandatory (chart wires BLENDER_MCP_API_KEYS / BLENDER_MCP_API_KEYS_FILE).
CMD ["blender-mcp", "--transport", "streamable-http", "sse", "--host", "0.0.0.0", "--port", "9104"]
