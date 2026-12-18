# =============================================================================
# blender-mcp-blender — headless Blender sidecar for blender-mcp
#
# Runs upstream Blender (GUI, under Xvfb + Mesa software GL) with the
# UNMODIFIED upstream mcp-for-blender add-on enabled. The add-on auto-starts
# its JSON-over-TCP command server on loopback:9876; the blender-mcp server
# container in the same pod connects to 127.0.0.1:9876 over the shared pod
# network namespace. No port is exposed and no Service selects this container.
#
# Build & push (context = this blender/ directory; also done by automation.sh):
#   docker buildx build -t ghcr.io/ai-solution-eng/blender-mcp-blender:v0.1.0 . --push
#
# Pinned third-party artifacts — BOTH are fetched and SHA-256 verified at build
# time; the build FAILS CLOSED on any download error or hash mismatch:
# * Blender 4.5.18 LTS, Linux x64 (GPL-3.0-or-later)
#     blender-4.5.18-linux-x64.tar.xz
#     sha256 1109ac2261edee8d1074283ddefc6f150a7590e1d6c73ac00144ce64cc81ffad
#   Verified 2026-12-15 against the official mirror directory listings and
#   .sha256 files on ftp.nluug.nl and mirrors.aliyun.com (both agreed; release
#   dated 2026-12-15). download.blender.org is the canonical primary URL but
#   returned HTTP 403 through the agent sandbox relay proxy, hence the fallback
#   URL list (ARG BLENDER_URLS). Every URL is checked against the same pinned
#   SHA-256, so a mirror can only fail the build, never change the bits.
# * mcp-for-blender 2.6.6, the bundled add-on (GPL-3.0-or-later)
#     mcp_for_blender-2.6.6-py3-none-any.whl
#     sha256 1210f33c33bdaccad247a64815b384e994ee9523f8cd8256e945007eedc0c287
#   Taken from PyPI JSON (https://pypi.org/pypi/mcp-for-blender/2.6.6/json,
#   uploaded 2026-12-15T17:48:45Z, license_expression GPL-3.0-or-later). The
#   wheel is unzipped, not installed: only blender_mcp/bundled/addon.py (copied
#   byte-for-byte) and the two licence files ship.
#
# Licence boundary: Blender and the add-on are GPL-3.0-or-later; our launcher
# (Dockerfile, entrypoint.sh, start_addon.py) is MIT. See NOTICE (installed at
# /opt/blender/NOTICE) and README.md in this directory.
# =============================================================================

# --- Stage 1: fetch + verify the upstream add-on from PyPI -------------------
# python:slim is used only for pip's downloader and the stdlib zipfile reader;
# nothing from this stage runs in the final image except addon.py + licences.
FROM python:3.12-slim-bookworm AS upstream

ARG MCP_FOR_BLENDER_VERSION=2.6.6
ARG MCP_FOR_BLENDER_WHEEL_SHA256=1210f33c33bdaccad247a64815b384e994ee9523f8cd8256e945007eedc0c287

RUN set -eux; \
    pip download \
        --no-deps \
        --only-binary=:all: \
        --no-cache-dir \
        --dest /tmp/wheels \
        "mcp-for-blender==${MCP_FOR_BLENDER_VERSION}"; \
    WHEEL="/tmp/wheels/mcp_for_blender-${MCP_FOR_BLENDER_VERSION}-py3-none-any.whl"; \
    test -f "${WHEEL}"; \
    echo "${MCP_FOR_BLENDER_WHEEL_SHA256}  ${WHEEL}" | sha256sum -c -; \
    mkdir -p /opt/upstream; \
    python -m zipfile -e "${WHEEL}" /opt/upstream; \
    test -s /opt/upstream/blender_mcp/bundled/addon.py; \
    echo "upstream addon sha256: $(sha256sum /opt/upstream/blender_mcp/bundled/addon.py)"; \
    mkdir -p /opt/licenses; \
    LIC="$(find /opt/upstream -type f -path '*dist-info*' -name LICENSE | head -n1)"; \
    MIT="$(find /opt/upstream -type f -path '*dist-info*' -name LICENSE-MIT | head -n1)"; \
    test -n "${LIC}"; \
    cp "${LIC}" /opt/licenses/LICENSE.mcp-for-blender; \
    grep -q 'GNU GENERAL PUBLIC LICENSE' /opt/licenses/LICENSE.mcp-for-blender; \
    if [ -n "${MIT}" ]; then cp "${MIT}" /opt/licenses/LICENSE-MIT.mcp-for-blender; else printf '%s\n' "LICENSE-MIT was not present in the mcp-for-blender ${MCP_FOR_BLENDER_VERSION} wheel; the wheel ships LICENSE only." > /opt/licenses/LICENSE-MIT.mcp-for-blender; fi; \
    ls -l /opt/licenses /opt/upstream/blender_mcp/bundled/addon.py

# --- Stage 2: runtime image --------------------------------------------------
# Base pinned by tag only: debian:bookworm-slim is a moving tag. Pin its digest
# (docker buildx imagetools inspect debian:bookworm-slim) before a production
# release if the build policy requires digest pins.
FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="blender-mcp-blender" \
      org.opencontainers.image.description="Blender 4.5.18 LTS under Xvfb + unmodified upstream mcp-for-blender 2.6.6 add-on (loopback:9876) for blender-mcp" \
      org.opencontainers.image.source="https://github.com/ai-solution-eng/blender-mcp" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

ARG BLENDER_VERSION=4.5.18
ARG BLENDER_TARBALL_SHA256=1109ac2261edee8d1074283ddefc6f150a7590e1d6c73ac00144ce64cc81ffad
# Canonical primary + two official mirrors. Every candidate is downloaded and
# checked against the pinned SHA-256; the loop falls through to the next URL only
# on download OR checksum failure. Override to add/rotate a mirror:
#   --build-arg BLENDER_URLS="https://host/path/blender-4.5.18-linux-x64.tar.xz"
ARG BLENDER_URLS="https://download.blender.org/release/Blender4.5/blender-${BLENDER_VERSION}-linux-x64.tar.xz https://ftp.nluug.nl/pub/graphics/blender/release/Blender4.5/blender-${BLENDER_VERSION}-linux-x64.tar.xz https://mirrors.aliyun.com/blender/release/Blender4.5/blender-${BLENDER_VERSION}-linux-x64.tar.xz"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/blender \
    BLENDER_USER_SCRIPTS=/opt/blender-user \
    BLENDERMCP_NO_UPDATE_CHECK=1 \
    DISABLE_TELEMETRY=1 \
    TMPDIR=/tmp \
    LIBGL_ALWAYS_SOFTWARE=1 \
    GALLIUM_DRIVER=llvmpipe

# Runtime dependencies, all explicit (--no-install-recommends) so the image does
# not rely on the Blender tarball's bundled libs alone:
# * xvfb + xauth          virtual X11 display (GUI Blender; upstream issue #251)
#                         and xvfb-run's Xauthority handling.
# * Mesa software GL      libgl1, libglx-mesa0, libegl1, libegl-mesa0, libgles2,
#                         libglu1-mesa + libgl1-mesa-dri (llvmpipe/swrast) so the
#                         Blender UI, EEVEE and viewport screenshots get an OpenGL
#                         context with no GPU.
# * X11/xcb/xkb/wayland   libs the official Blender binary links/dlopens, plus
#                         libsm6/libice6/libfontconfig1/fonts-dejavu-core for UI.
# * libgomp1 + libtbb12   OpenMP / TBB (Cycles CPU threading).
# * iproute2              "ss", REQUIRED by the chart's sidecar probes:
#                         sh -c "ss -ltn 2>/dev/null | grep -q ':9876 '"
# * procps                ps/pgrep/pkill for debugging.
# * ca-certificates + curl + xz-utils   build-time download/verify/extract; curl
#                         stays for the GPL source-offer/debug workflow. The
#                         container needs NO egress at runtime for supported tools.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        xz-utils \
        xvfb \
        xauth \
        iproute2 \
        procps \
        libgl1 \
        libglx-mesa0 \
        libegl1 \
        libegl-mesa0 \
        libgles2 \
        libgl1-mesa-dri \
        libglu1-mesa \
        libx11-6 \
        libx11-xcb1 \
        libxext6 \
        libxrender1 \
        libxfixes3 \
        libxi6 \
        libxxf86vm1 \
        libxrandr2 \
        libxcursor1 \
        libxinerama1 \
        libxkbcommon0 \
        libxkbcommon-x11-0 \
        libsm6 \
        libice6 \
        libfontconfig1 \
        fonts-dejavu-core \
        libgomp1 \
        libtbb12 \
        libdbus-1-3 \
        libwayland-client0 \
        libwayland-egl1 \
        libopenal1 \
        libcurl4 \
        libxml2 \
        libxcb1 \
        libxcb-dri3-0 \
        libxcb-glx0 \
        libxcb-icccm4 \
        libxcb-image0 \
        libxcb-keysyms1 \
        libxcb-randr0 \
        libxcb-render-util0 \
        libxcb-shape0 \
        libxcb-shm0 \
        libxcb-sync1 \
        libxcb-xfixes0 \
        libxcb-xinerama0 \
        libxcb-xkb1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home blender \
    && mkdir -p /data/.tmp /data/scenes /data/renders /opt/blender /opt/blender-user/addons \
    && chown -R blender:blender /data /home/blender

# Fetch the pinned official Blender tarball, verify SHA-256 (fail closed), and
# extract it into /opt/blender (--strip-components=1 -> /opt/blender/blender).
# The ldd check and `blender --version` prove the binary loads and that no
# shared library is missing BEFORE the slower GUI smoke below.
RUN set -eux; \
    ok=0; \
    for url in ${BLENDER_URLS}; do \
        echo "==> Downloading Blender ${BLENDER_VERSION} from ${url}"; \
        rm -f /tmp/blender.tar.xz; \
        if curl -fsSL --retry 2 --retry-delay 2 --connect-timeout 20 --max-time 900 -o /tmp/blender.tar.xz "${url}" \
            && echo "${BLENDER_TARBALL_SHA256}  /tmp/blender.tar.xz" | sha256sum -c -; then \
            ok=1; break; \
        fi; \
        echo "WARNING: ${url} failed download or SHA-256 verification; trying next URL" >&2; \
    done; \
    [ "${ok}" = "1" ] || { echo "FATAL: could not fetch a verified Blender ${BLENDER_VERSION} tarball (sha256 ${BLENDER_TARBALL_SHA256}); pass --build-arg BLENDER_URLS=<url ...>" >&2; exit 1; }; \
    tar -xJf /tmp/blender.tar.xz -C /opt/blender --strip-components=1; \
    rm -f /tmp/blender.tar.xz; \
    test -x /opt/blender/blender; \
    ln -s /opt/blender/blender /usr/local/bin/blender; \
    if ldd /opt/blender/blender | grep -q 'not found'; then ldd /opt/blender/blender | grep 'not found'; echo 'FATAL: Blender links shared libraries that are missing from this image (add them to the apt-get layer above)' >&2; exit 1; fi; \
    /opt/blender/blender --version > /tmp/blender-version.txt; \
    head -n 3 /tmp/blender-version.txt; \
    grep -q "Blender ${BLENDER_VERSION}" /tmp/blender-version.txt; \
    rm -f /tmp/blender-version.txt

# Upstream add-on (UNMODIFIED) + its GPL/MIT licence texts from stage 1.
# Blender discovers user add-ons under $BLENDER_USER_SCRIPTS/addons/: a file named
# blender_mcp.py is the module 'blender_mcp', enabled by start_addon.py. NOTICE
# (authored in this repo) records sources, hashes and the GPL source offer; the
# licence texts are extracted from the pinned wheel, not retyped.
COPY --from=upstream /opt/upstream/blender_mcp/bundled/addon.py /opt/blender-user/addons/blender_mcp.py
COPY --from=upstream /opt/licenses/LICENSE.mcp-for-blender /opt/blender/LICENSE.mcp-for-blender
COPY --from=upstream /opt/licenses/LICENSE-MIT.mcp-for-blender /opt/blender/LICENSE-MIT.mcp-for-blender
COPY NOTICE /opt/blender/NOTICE
COPY start_addon.py /opt/blender/start_addon.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh /opt/blender/start_addon.py \
    && chmod 0644 /opt/blender/LICENSE.mcp-for-blender /opt/blender/LICENSE-MIT.mcp-for-blender /opt/blender/NOTICE /opt/blender-user/addons/blender_mcp.py \
    && chmod -R a+rX /opt/blender /opt/blender-user

# End-to-end GUI smoke (build-time gate): launch the real entrypoint under a
# timeout and wait for start_addon.py's timer probe to report the add-on socket
# accepting connections on 127.0.0.1:9876. This proves Xvfb + software GL + GUI
# Blender + unmodified add-on auto-start work in THIS image — the failure mode
# that otherwise only shows up as CrashLoopBackOff / an unready pod in the
# cluster. Runs as root (before USER 10001); the home/config and /tmp files it
# creates are removed afterwards so the runtime uid starts from a clean image.
# If a build host forbids running Xvfb (unusual — it needs no privileges and no
# GPU), pass --build-arg SKIP_GUI_SMOKE=1 to skip the proof.
ARG SKIP_GUI_SMOKE=0
RUN set -eu; \
    if [ "${SKIP_GUI_SMOKE}" = "1" ]; then \
        echo "WARNING: SKIP_GUI_SMOKE=1 — skipping the Xvfb + Blender + add-on socket smoke test"; \
        exit 0; \
    fi; \
    /usr/local/bin/entrypoint.sh > /tmp/gui-smoke.log 2>&1 & \
    smoke_pid=$!; \
    ok=0; \
    for i in $(seq 1 60); do \
        if grep -q 'addon socket accepted a connection on 127.0.0.1:9876' /tmp/gui-smoke.log 2>/dev/null; then ok=1; break; fi; \
        if ! kill -0 "${smoke_pid}" 2>/dev/null; then break; fi; \
        sleep 1; \
    done; \
    kill -TERM "${smoke_pid}" 2>/dev/null || true; \
    sleep 1; \
    kill -KILL "${smoke_pid}" 2>/dev/null || true; \
    pkill -KILL -x blender 2>/dev/null || true; \
    pkill -KILL -x Xvfb 2>/dev/null || true; \
    echo "----- gui-smoke.log (first 200 lines) -----"; \
    sed -n '1,200p' /tmp/gui-smoke.log 2>/dev/null || true; \
    echo "-------------------------------------------"; \
    rm -f /tmp/gui-smoke.log /tmp/.X*-lock; \
    rm -rf /tmp/.X11-unix/X* /home/blender/.config /home/blender/.cache /home/blender/.local; \
    chown -R blender:blender /data /home/blender 2>/dev/null || true; \
    if [ "${ok}" != "1" ]; then echo "FATAL: GUI smoke failed — the add-on socket did not come up (see log above)" >&2; exit 1; fi; \
    echo "GUI smoke OK: add-on socket accepted a connection on 127.0.0.1:9876"

USER 10001

# No EXPOSE: the add-on's unauthenticated TCP socket binds loopback:9876 only, and
# the chart creates no Service/port for this container. Do NOT add EXPOSE or a
# bind_address override — the server container reaches it over the pod's shared
# network namespace.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
