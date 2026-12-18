"""Blender startup script for the blender-mcp-blender sidecar image.

Run by entrypoint.sh as:

    xvfb-run -a -s '-screen 0 1280x1024x24 -nolisten tcp' \\
        blender --python /opt/blender/start_addon.py

What it does
------------
1. Enables the UNMODIFIED upstream mcp-for-blender add-on
   (/opt/blender-user/addons/blender_mcp.py, module 'blender_mcp'), extracted
   byte-for-byte from the pinned mcp-for-blender 2.6.6 PyPI wheel at image build
   time.
   It is enabled with default_set=False (nothing is written to the user's
   enabled-addons preferences) and persistent=True (Blender keeps it enabled for
   the whole session, including across open_mainfile / read_homefile).
2. Relies on the add-on's own auto-start timer to bind its JSON-over-TCP command
   socket on 127.0.0.1:9876. Add-on defaults: bind_address 'localhost', port
   9876, allow_remote_connections False, auto_start_server True. Handler threads
   queue commands to Blender's main thread via bpy.app.timers.
3. Schedules a probe timer that connects to 127.0.0.1:9876 and prints a
   machine-readable marker once the socket accepts connections. The sidecar
   image's build-time GUI smoke waits for that marker; at runtime the same timer
   exits the process non-zero if the socket never comes up, so the pod goes into
   CrashLoopBackOff with a log instead of sitting unready until the startup
   probe expires.

Why a GUI Blender under Xvfb and not 'blender -b'
-------------------------------------------------
Upstream's add-on deliberately refuses to start its server in background mode
(upstream issue #251): bpy.app.timers do not run under 'blender -b', so queued
commands never execute. 'xvfb-run blender' (a GUI Blender on a virtual X11
display with Mesa llvmpipe software GL) is upstream's documented workaround.

Security
--------
* Loopback only. Never set bind_address=0.0.0.0 or allow_remote_connections=True:
  the add-on socket is unauthenticated plaintext JSON and its execute_code
  command runs arbitrary Python in this process. The chart exposes no port or
  Service for this container; the blender-mcp server container reaches it over
  the pod's shared network namespace (BLENDER_HOST=127.0.0.1,
  BLENDER_PORT=9876).
* This script and entrypoint.sh are our MIT code; the add-on is GPL and remains
  unmodified (its preferences, including remote access, stay at upstream
  defaults). We only read the preferences to log posture and fail closed if a
  saved profile ever contradicts loopback-only.
"""

from __future__ import annotations

import os
import socket
import sys
import traceback

import addon_utils
import bpy

ADDON_MODULE = "blender_mcp"
EXPECTED_HOST = "127.0.0.1"
EXPECTED_PORT = 9876
PROBE_INTERVAL_SECONDS = 2.0
PROBE_MAX_ATTEMPTS = 45  # ~90 s after startup; the chart's startup probe allows 300 s.
PROBE_MARKER = f"addon socket accepted a connection on {EXPECTED_HOST}:{EXPECTED_PORT}"

_PREFIX = "[blender-mcp-start]"
_probe_attempts = 0


def _log(message: str) -> None:
    print(f"{_PREFIX} {message}", flush=True)


def _fatal(message: str) -> None:
    """Exit non-zero even from inside a timer callback.

    Blender swallows ordinary Python exceptions raised by --python scripts and
    keeps the GUI loop running; os._exit() is the reliable way to turn a startup
    failure into a container exit (=> Kubernetes CrashLoopBackOff + logs).
    """
    print(f"{_PREFIX} FATAL: {message}", file=sys.stderr, flush=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(1)


def _importable_addons_dir() -> None:
    """Make sure $BLENDER_USER_SCRIPTS/addons is importable as a top-level module path.

    Blender normally adds the user add-ons directory to sys.path during startup;
    do it defensively so addon_utils.enable('blender_mcp') resolves
    /opt/blender-user/addons/blender_mcp.py even if that initialization order
    differs between Blender builds.
    """
    scripts_dir = os.environ.get("BLENDER_USER_SCRIPTS", "/opt/blender-user")
    addons_dir = os.path.join(scripts_dir, "addons")
    if os.path.isdir(addons_dir) and addons_dir not in sys.path:
        sys.path.insert(0, addons_dir)


def _addon_preferences():
    """Return the add-on preferences object, or None when none was instantiated."""
    try:
        addon = bpy.context.preferences.addons.get(ADDON_MODULE)
        return addon.preferences if addon is not None else None
    except Exception:  # preference lookup must never break startup
        return None


def _verify_loopback_only() -> None:
    """Fail closed unless the effective add-on socket posture is loopback-only."""
    prefs = _addon_preferences()
    if prefs is None:
        # default_set=False -> the add-on is not written into preferences.addons,
        # so Blender does not instantiate its AddonPreferences; the add-on's own
        # defaults are therefore in force (upstream 2.6.6): bind_address
        # 'localhost', port 9876, allow_remote_connections False,
        # auto_start_server True.
        _log(
            "add-on preferences object not instantiated (default_set=False): upstream defaults apply "
            f"(bind_address='localhost', port={EXPECTED_PORT}, allow_remote_connections=False, "
            "auto_start_server=True)"
        )
        return
    bind = str(getattr(prefs, "bind_address", "localhost") or "localhost")
    port = int(getattr(prefs, "port", EXPECTED_PORT) or EXPECTED_PORT)
    allow_remote = bool(getattr(prefs, "allow_remote_connections", False))
    auto_start = bool(getattr(prefs, "auto_start_server", True))
    _log(
        f"add-on preferences: bind_address={bind!r} port={port} "
        f"allow_remote_connections={allow_remote} auto_start_server={auto_start}"
    )
    if allow_remote or bind not in ("localhost", EXPECTED_HOST):
        _fatal(
            "add-on preferences would expose the unauthenticated socket beyond loopback "
            f"(bind_address={bind!r}, allow_remote_connections={allow_remote}); refusing to start. "
            "Reset the Blender user preferences (HOME/config) or keep the loopback defaults."
        )
    if port != EXPECTED_PORT:
        _fatal(
            f"add-on port is {port}, expected {EXPECTED_PORT}; the blender-mcp server dials "
            "BLENDER_PORT=9876"
        )
    if not auto_start:
        _fatal(
            "add-on auto_start_server is disabled; the socket would never bind. "
            "Reset the Blender user preferences or keep the upstream default (true)."
        )


def _enable_addon() -> None:
    if bpy.app.background:
        _fatal(
            "Blender is running in background mode (blender -b). The upstream add-on deliberately "
            "refuses to start its socket there (upstream issue #251: bpy.app.timers do not run "
            "under -b). Run GUI Blender under Xvfb instead -- that is what entrypoint.sh does."
        )

    _importable_addons_dir()
    errors: list[str] = []

    def _on_error(exc: BaseException) -> None:
        errors.append(f"{type(exc).__name__}: {exc}")
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)

    # default_set=False: do NOT write the add-on into the user's enabled-addons
    # preferences (there is no persisted userpref; HOME is an emptyDir in the
    # pod). That also means preferences.addons never contains 'blender_mcp'.
    #
    # persistent=True is LOAD-BEARING for open_scene / reset_scene. Verified
    # against Blender 4.5 scripts/modules/addon_utils.py:
    #   enable(module_name, *, default_set=False, persistent=False, ...):
    #     "persistent: Ensure the addon is enabled for the entire session
    #      (after loading new files)."
    #   check(module_name) -> (loaded_default, loaded_state):
    #     loaded_default = module_name in _preferences.addons   # False for us
    #     if mod and getattr(mod, "__addon_persistent__", False):
    #         loaded_default = True                             # <- persistent=True
    #   reset_all(): "Sets the addon state based on the user preferences.";
    #     for each add-on it computes is_enabled, is_loaded = check(name) and
    #     calls disable(name) when is_loaded and not is_enabled.
    # With persistent=False, loaded_default stays False (default_set=False keeps
    # the add-on out of preferences.addons) while loaded_state is True, so the
    # next reset_all() (triggered when Blender reloads add-on state, e.g.
    # reading a homefile / a new file) would unregister the add-on, close the
    # socket, and break every later tool call. persistent=True forces
    # loaded_default=True, so is_enabled == is_loaded and the add-on survives.
    # The live pod check (save/open/reset, then get_addon_status) is in
    # documentation/VERIFICATION.md.
    result = addon_utils.enable(
        ADDON_MODULE,
        default_set=False,
        persistent=True,
        handle_error=_on_error,
    )
    if result is None or errors:
        addons_dir = os.path.join(
            os.environ.get("BLENDER_USER_SCRIPTS", "/opt/blender-user"), "addons"
        )
        _fatal(
            f"could not enable the upstream '{ADDON_MODULE}' add-on from "
            f"{addons_dir}/blender_mcp.py: "
            + ("; ".join(errors) if errors else "addon_utils.enable returned None")
        )
    _verify_loopback_only()
    _log(
        f"enabled add-on module '{ADDON_MODULE}' "
        "(unmodified mcp-for-blender add-on; auto-start timer armed)"
    )


def _probe_socket():
    """Timer callback: wait for the add-on socket, then print the marker once."""
    global _probe_attempts
    _probe_attempts += 1
    try:
        with socket.create_connection((EXPECTED_HOST, EXPECTED_PORT), timeout=1.0):
            pass
    except OSError as exc:
        if _probe_attempts >= PROBE_MAX_ATTEMPTS:
            _fatal(
                f"the add-on socket did not accept a connection on {EXPECTED_HOST}:{EXPECTED_PORT} "
                f"after {_probe_attempts} attempts (~{_probe_attempts * PROBE_INTERVAL_SECONDS:.0f} s): "
                f"{exc}. Check the Blender/add-on log lines above (add-on enable traceback, Xvfb/GL "
                "errors, or a port clash on 9876)."
            )
        if _probe_attempts in (1, 5, 15, 30):
            _log(
                f"waiting for the add-on socket on {EXPECTED_HOST}:{EXPECTED_PORT} "
                f"(attempt {_probe_attempts}: {exc})"
            )
        return PROBE_INTERVAL_SECONDS
    _log(PROBE_MARKER)
    return None


def main() -> None:
    _log(
        f"Blender {bpy.app.version_string} starting under Xvfb "
        f"(DISPLAY={os.environ.get('DISPLAY', '?')}); enabling '{ADDON_MODULE}'"
    )
    _enable_addon()
    bpy.app.timers.register(_probe_socket, first_interval=PROBE_INTERVAL_SECONDS, persistent=False)
    _log(
        "startup script done; Blender GUI event loop is running; "
        f"waiting for the add-on socket on {EXPECTED_HOST}:{EXPECTED_PORT}"
    )


try:
    main()
except BaseException as exc:  # turn any startup failure into a non-zero container exit
    if isinstance(exc, SystemExit):
        raise
    traceback.print_exc()
    _fatal(f"unexpected error in start_addon.py: {type(exc).__name__}: {exc}")
