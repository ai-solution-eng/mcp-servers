#!/bin/sh
# Entrypoint for the blender-mcp-blender sidecar.
#
# Starts a GUI Blender under Xvfb with the unmodified upstream mcp-for-blender
# add-on enabled (see /opt/blender/start_addon.py). The add-on's auto-start
# timer binds an unauthenticated JSON-over-TCP socket on loopback:9876; the
# blender-mcp server container in the same pod reaches it at 127.0.0.1:9876
# (pod containers share one network namespace). 'blender -b' is NOT supported
# by the add-on (upstream issue #251: it drains its command queue from
# bpy.app.timers, which do not run in background mode), so a virtual X11
# display + Mesa software GL is the supported headless path.
#
# Security posture:
# * Loopback only: the add-on binds localhost:9876 (its default). The chart
#   exposes no port and no Service for this container. NEVER set the add-on
#   bind_address to 0.0.0.0 / a pod IP or enable allow_remote_connections: the
#   socket has no authentication and can execute Python in Blender.
# * Runs as non-root uid 10001 (USER 10001 in the Dockerfile; chart read-only
#   rootfs + dropped capabilities + no service-account token). The only writes
#   are /tmp (X11 socket + Xauthority + TMPDIR), $HOME (Blender config; an
#   emptyDir in the chart) and /data (the shared PVC, best-effort).
set -eu

# X11 socket dir: Xvfb creates it itself, but a stale dir or a pre-created
# read-only /tmp can trip it. Best-effort: never crash-loop on a /tmp hiccup.
mkdir -p /tmp/.X11-unix 2>/dev/null || true
chmod 1777 /tmp/.X11-unix 2>/dev/null || true

# Shared data volume: the MCP server creates scenes/, renders/ and .tmp/ lazily
# too; the sidecar only writes under /data when an MCP tool tells Blender to
# (save/open .blend, render outputs). Tolerant by design: the PVC may be mounted
# with fsGroup 10001 or carry pre-existing root-owned dirs; a permission hiccup
# must not stop the add-on socket from coming up.
mkdir -p /data/.tmp /data/scenes /data/renders 2>/dev/null || true

# Blender's user config dir under $HOME (emptyDir in the chart); create it
# when the image's /home/blender is used without a mount (local docker run).
mkdir -p "${HOME:-/home/blender}/.config/blender" 2>/dev/null || true

# Software GL only: this image ships Mesa's llvmpipe (libgl1-mesa-dri) and no
# GPU userspace. libgl1-mesa-dri is REQUIRED so EEVEE and the add-on's viewport
# screenshot (look mode=viewport) get an OpenGL context under Xvfb; Cycles CPU
# renders (look mode=camera) do not need GL. A GPU-enabled variant must remove
# these overrides and add drivers/device mounts -- see README "GPU is not wired".
export LIBGL_ALWAYS_SOFTWARE="${LIBGL_ALWAYS_SOFTWARE:-1}"
export GALLIUM_DRIVER="${GALLIUM_DRIVER:-llvmpipe}"

# Contract env (the chart sets the same values on the sidecar container; these
# defaults keep a bare 'docker run' of the image working):
#   HOME=/home/blender            Blender config + Xauthority home (emptyDir in chart)
#   BLENDER_USER_SCRIPTS=/opt/blender-user   where addons/blender_mcp.py lives (read-only)
#   BLENDERMCP_NO_UPDATE_CHECK=1  no PyPI update check (upstream server env; harmless here)
#   TMPDIR=/tmp                   scratch on the chart's /tmp emptyDir (read-only rootfs)
export TMPDIR="${TMPDIR:-/tmp}"
export HOME="${HOME:-/home/blender}"
export BLENDER_USER_SCRIPTS="${BLENDER_USER_SCRIPTS:-/opt/blender-user}"
export BLENDERMCP_NO_UPDATE_CHECK="${BLENDERMCP_NO_UPDATE_CHECK:-1}"
# Defense-in-depth: upstream telemetry is server-driven and our server has none,
# but keep the generic opt-out set (the add-on image never needs egress).
export DISABLE_TELEMETRY="${DISABLE_TELEMETRY:-1}"

# xvfb-run must NOT be PID 1. Its readiness handshake starts Xvfb and then
# `wait`s for Xvfb's SIGUSR1-to-parent; Xvfb deliberately does not signal
# PID 1 (getppid() != 1). `exec xvfb-run` made it PID 1 in the pod, so Xvfb
# came up and listened but Blender was never launched: no logs (Xvfb output
# went to xvfb-run's default /dev/null) and the :9876 startup probe failed
# forever. Run it as a child instead — Xvfb's parent is then xvfb-run, not
# PID 1, and the handshake completes. Do not "simplify" this back to exec.
#   -e /dev/stderr  routes xauth/Xvfb diagnostics into the container log;
#                   the xvfb-run default is /dev/null (silent failures).
# 'wait' makes this shell (PID 1) reap xvfb-run and keeps the container alive
# for as long as the Xvfb+Blender pair runs; the TERM/INT trap passes a
# container stop on to xvfb-run (PID 1 exiting tears the namespace down).
# 1280x1024x24 matches the viewport screenshot expectations.
xvfb-run -a -e /dev/stderr -s "-screen 0 1280x1024x24 -nolisten tcp" \
    blender --python /opt/blender/start_addon.py &
child=$!
trap 'kill -TERM "$child" 2>/dev/null' TERM INT
wait "$child"
