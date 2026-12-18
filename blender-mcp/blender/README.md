# `blender-mcp-blender` — headless Blender sidecar

This directory builds the second container of the `blender-mcp` pod: an
upstream **Blender 4.5.18 LTS** GUI running under **Xvfb** with Mesa software
GL, plus the **unmodified upstream `mcp-for-blender` 2.6.6 add-on**, which
auto-starts its JSON-over-TCP command socket on **`127.0.0.1:9876`**.

```
agent ──► gateway ──► blender-mcp server (:9104, API-key auth)
                          │  JSON-over-TCP, pod-localhost
                          ▼
              127.0.0.1:9876  ◄── upstream add-on (unmodified, GPL)
                                     │ bpy.app.timers queue
                                     ▼
                         Blender 4.5.18 GUI  ── Xvfb + llvmpipe (software GL)
```

The sidecar exposes **no port**, has **no Service**, and binds only loopback:
the add-on socket is unauthenticated and can execute arbitrary Python in
Blender, so the pod boundary (shared network namespace with the server
container only) plus the server's mandatory API key are the access controls.
See [../documentation/DEPLOYMENT.md](../documentation/DEPLOYMENT.md) and
[../documentation/FEATURES.md](../documentation/FEATURES.md) for the full
architecture and threat model.

## Files in this directory

| File | Purpose | Licence |
|---|---|---|
| `Dockerfile` | two-stage build: stage 1 fetches/verifies the add-on wheel; stage 2 installs Blender + Xvfb + Mesa and runs the GUI smoke test | MIT (our code) |
| `entrypoint.sh` | prepares `/tmp/.X11-unix`, `/data` subdirs, `/home/blender` config, exports the contract env, then runs `xvfb-run -a -e /dev/stderr -s '-screen 0 1280x1024x24 -nolisten tcp' blender --python /opt/blender/start_addon.py` as a **child** and `wait`s on it (never `exec`: xvfb-run must not be PID 1 — see "Limitations") | MIT |
| `start_addon.py` | enables the unmodified add-on via `addon_utils.enable('blender_mcp', default_set=False, persistent=True)`, verifies loopback-only posture, probes `127.0.0.1:9876`, exits non-zero if the socket never comes up | MIT |
| `NOTICE` | third-party notices, pinned hashes, GPL source links/source offer; installed at `/opt/blender/NOTICE` | — |
| `README.md` | this file | — |

The unmodified upstream `addon.py` and Blender are **not committed to this
repo** — they are fetched from their pinned releases and SHA-256 verified at
image build time; `NOTICE` records exactly what was pinned.

## Pinned versions and how they were verified (2026-12-15)

| Component | Pin | Source | SHA-256 | Verification evidence |
|---|---|---|---|---|
| Blender | **4.5.18 LTS**, Linux x64 | `blender-4.5.18-linux-x64.tar.xz` from `https://download.blender.org/release/Blender4.5/` (primary; also `https://ftp.nluug.nl/pub/graphics/blender/release/Blender4.5/` and `https://mirrors.aliyun.com/blender/release/Blender4.5/`) | `sha256:1109ac2261edee8d1074283ddefc6f150a7590e1d6c73ac00144ce64cc81ffad` | Release dated 2026-12-15. The directory listings and the `blender-4.5.18.sha256` files on **both** official mirrors (`ftp.nluug.nl`, `mirrors.aliyun.com`) were fetched and agree on the file name + hash. `download.blender.org` itself returned HTTP 403 through the agent sandbox's relay proxy, so it was verified only via those mirrors; the build checks the same SHA-256 and greps `Blender 4.5.18` from `blender --version`. |
| mcp-for-blender (add-on) | **2.6.6** | `mcp_for_blender-2.6.6-py3-none-any.whl` from PyPI (`https://pypi.org/project/mcp-for-blender/2.6.6/`) | `sha256:1210f33c33bdaccad247a64815b384e994ee9523f8cd8256e945007eedc0c287` | PyPI JSON (`https://pypi.org/pypi/mcp-for-blender/2.6.6/json`) read 2026-12-15: wheel 305,823 bytes, uploaded 2026-12-15T17:48:45Z, `license_expression: GPL-3.0-or-later`, `license_files: [LICENSE, LICENSE-MIT]`. Build downloads with `pip download --no-deps --only-binary=:all:`, verifies this hash, and records the add-on file's own SHA-256 in the build log. |
| Runtime base | `debian:bookworm-slim` | Docker Hub | — | Tag only (not digest-pinned); pin the digest for production if required. |
| Build-stage base | `python:3.12-slim-bookworm` | Docker Hub | — | Tag only; used solely to run `pip download` + stdlib `zipfile`. |

Blender 4.5 is the current LTS line and satisfies the add-on's `bl_info`
minimum (`>= 3.0.0`). The server's camera render uses **Cycles CPU**, which is
supported headless under Xvfb and does not depend on GPU/EEVEE.

### Bumping the pins

- **Blender**: update `ARG BLENDER_VERSION`, `ARG BLENDER_TARBALL_SHA256` (and
  the URLs in `ARG BLENDER_URLS` if the release path changes), plus `NOTICE`
  and this README. `&&`-free: every candidate URL must match the new hash.
- **Add-on**: update `ARG MCP_FOR_BLENDER_VERSION`,
  `ARG MCP_FOR_BLENDER_WHEEL_SHA256` (from the PyPI JSON for that release),
  plus `NOTICE` and this README. The add-on protocol version is asserted
  indirectly by `get_addon_status` on the server side.

## How the add-on is fetched (and why not `pip install`)

Stage 1 (`FROM python:3.12-slim-bookworm AS upstream`):

1. `pip download --no-deps --only-binary=:all: --dest /tmp/wheels mcp-for-blender==2.6.6`
   — resolves the wheel from PyPI without installing anything or pulling
   dependencies (`mcp<2,>=1.26.0`, `httpx>=0.27.0` are **not** needed: only the
   single-file `addon.py` is used, and no upstream Python code runs in either
   image).
2. `sha256sum -c` against the pinned wheel hash — fail closed.
3. `python -m zipfile -e` unpacks the wheel to `/opt/upstream` (stdlib; no pip
   installer, no `.pth`/entry-point side effects).
4. `blender_mcp/bundled/addon.py` is copied **byte-for-byte** to
   `/opt/blender-user/addons/blender_mcp.py`; its SHA-256 is printed to the
   build log for provenance.
5. `LICENSE` and `LICENSE-MIT` are copied out of the wheel's
   `mcp_for_blender-2.6.6.dist-info/licenses/` into `/opt/blender/` as
   `LICENSE.mcp-for-blender` and `LICENSE-MIT.mcp-for-blender` (the build fails
   if `LICENSE` is missing or does not contain `GNU GENERAL PUBLIC LICENSE`).

The final image contains only: `addon.py`, the two licence texts, `NOTICE`,
`start_addon.py`, `entrypoint.sh`, and Blender itself. Nothing upstream is
modified.

## Image layout

| Path | What |
|---|---|
| `/opt/blender/blender` | Blender 4.5.18 LTS binary (`--strip-components=1` of the official tarball) |
| `/usr/local/bin/blender` | symlink to `/opt/blender/blender` |
| `/opt/blender/start_addon.py` | our startup/enable/probe script (MIT) |
| `/opt/blender/NOTICE`, `LICENSE.mcp-for-blender`, `LICENSE-MIT.mcp-for-blender` | GPL notices + licence texts |
| `/opt/blender-user/addons/blender_mcp.py` | unmodified upstream add-on (`BLENDER_USER_SCRIPTS=/opt/blender-user`) |
| `/usr/local/bin/entrypoint.sh` | container entrypoint (MIT) |
| `/home/blender` | `HOME`; Blender config (`$HOME/.config/blender/4.5/...`); emptyDir in the chart |
| `/data` | shared PVC (fsGroup 10001); `/data/scenes`, `/data/renders`, `/data/.tmp` created tolerantly; Blender writes here only when an MCP tool tells it to |
| `/tmp` | `TMPDIR`; X11 socket dir `/tmp/.X11-unix`; emptyDir in the chart (read-only rootfs) |

## Runtime environment

| Env | Image default | Set by | Meaning |
|---|---|---|---|
| `HOME` | `/home/blender` | image ENV + chart | Blender user config and Xauthority home (chart mounts an emptyDir) |
| `BLENDER_USER_SCRIPTS` | `/opt/blender-user` | image ENV + chart | user scripts root; `addons/blender_mcp.py` lives under it (read-only) |
| `BLENDERMCP_NO_UPDATE_CHECK` | `1` | image ENV + chart | no PyPI update check |
| `TMPDIR` | `/tmp` | image ENV + chart | Xvfb/xauth/Blender scratch on the chart's `/tmp` emptyDir |
| `DISABLE_TELEMETRY` | `1` | image ENV | defence-in-depth opt-out; our server has no telemetry and never calls the add-on's provider/generation paths |
| `LIBGL_ALWAYS_SOFTWARE` | `1` | image ENV (entrypoint honours override) | force Mesa llvmpipe; unset for a GPU-enabled variant |
| `GALLIUM_DRIVER` | `llvmpipe` | image ENV (entrypoint honours override) | software rasteriser |

The chart sets `HOME`, `BLENDER_USER_SCRIPTS`, `BLENDERMCP_NO_UPDATE_CHECK`,
`TMPDIR` on the `blender` container; the server container owns
`BLENDER_HOST=127.0.0.1` / `BLENDER_PORT=9876` and dials this sidecar. The
add-on's socket always binds `127.0.0.1:9876` on the shared pod network
namespace — **never** `0.0.0.0`, and the chart publishes no sidecar port.
`start_addon.py` fails closed (non-zero exit) if a restored preferences
profile ever says `allow_remote_connections=True`, a non-loopback
`bind_address`, a port other than 9876, or `auto_start_server=False`.

## How it starts (and why GUI under Xvfb)

`entrypoint.sh`: creates `/tmp/.X11-unix` (1777), `/data/{.tmp,scenes,renders}`
and `$HOME/.config/blender` tolerantly, exports the env above, then:

```sh
exec xvfb-run -a -s "-screen 0 1280x1024x24 -nolisten tcp" \
    blender --python /opt/blender/start_addon.py
```

`start_addon.py` enables the add-on with
`addon_utils.enable("blender_mcp", default_set=False, persistent=True)`.
`default_set=False` means no persisted userpref is written (HOME is an
emptyDir), so the upstream defaults apply: bind `localhost`, port 9876,
`allow_remote_connections=False`, `auto_start_server=True`.
`persistent=True` is load-bearing for scene operations: Blender 4.5's
`addon_utils.check()` treats a persistent add-on as enabled-by-default for the
session (`__addon_persistent__` forces `loaded_default=True`), so the
`reset_all()` pass that runs when a new file/homefile is read keeps the add-on
registered instead of unloading it. With `persistent=False`, `open_scene`
(`wm.open_mainfile`) or `reset_scene` (`wm.read_homefile`) could unregister the
add-on, close the socket and break every later tool call. It then registers a
`bpy.app.timers` probe: once
`127.0.0.1:9876` accepts a connection it prints
`[blender-mcp-start] addon socket accepted a connection on 127.0.0.1:9876`.
If the socket is still not listening after ~90 s (45 attempts × 2 s) or the
add-on fails to enable, it prints a FATAL line and calls `os._exit(1)` — Blender
swallows ordinary script exceptions and would otherwise keep running without a
socket.

**Why not `blender -b`?** Upstream's add-on deliberately refuses to start its
server in background mode: it drains its command queue from `bpy.app.timers`,
which do not run under `--background` (upstream issue #251; commands never
execute). `xvfb-run -a blender` is upstream's documented workaround and is what
this image does.

## Probes

The chart's `blender` container uses exec probes (no port):

```sh
sh -c "ss -ltn 2>/dev/null | grep -q ':9876 '"
```

- `iproute2` (for `ss`) is installed in the image; `procps` (`ps`, `pgrep`) is
  there for debugging. The add-on binds `127.0.0.1:9876`, which `ss -ltn`
  prints as `127.0.0.1:9876`, matching `:9876 `.
- Chart timings: startup period 5 s × failureThreshold 60 (= 300 s; Blender +
  software GL + addon needs a few seconds), readiness 10 s × 6, liveness
  30 s × 6.
- The build-time GUI smoke waits up to 60 s for the probe marker; the runtime
  probe timer gives up at ~90 s and exits non-zero, so a broken start becomes a
  CrashLoopBackOff with logs instead of an indefinitely unready pod.
- Manual checks:

```sh
kubectl -n blender-mcp logs deploy/blender-mcp -c blender | grep blender-mcp-start
kubectl -n blender-mcp exec deploy/blender-mcp -c blender -- sh -c "ss -ltn | grep ':9876 '"
```

Expected log sequence:

```text
[blender-mcp-start] Blender 4.5.18 starting under Xvfb (DISPLAY=:99); enabling 'blender_mcp'
[blender-mcp-start] enabled add-on module 'blender_mcp' (unmodified mcp-for-blender add-on; auto-start timer armed)
[blender-mcp-start] startup script done; Blender GUI event loop is running; waiting for the add-on socket on 127.0.0.1:9876
[blender-mcp-start] addon socket accepted a connection on 127.0.0.1:9876
```

## Build, smoke test, push

From this directory (the build context is `blender/`):

```fish
docker buildx build -t ghcr.io/ai-solution-eng/blender-mcp-blender:v0.1.0 . --push
```

or from the repo root, `./automation.sh 0.1.0` builds and pushes **both**
images (`blender-mcp` then `blender-mcp-blender`), packages the chart with
`helm-p`, and prunes old archives. Release builds should be run from the user's
own shell (never from an agent session). A local build without push:

```fish
docker buildx build -t blender-mcp-blender:dev .
```

The build has a **build-time end-to-end GUI smoke test**: before `USER 10001`
it starts the real `entrypoint.sh`, waits up to 60 s for the probe marker on
`127.0.0.1:9876`, prints the log, kills Xvfb/Blender, cleans `/tmp` and
`/home/blender`, and **fails the build** if the add-on socket never came up.
That is the earliest possible proof that Xvfb + software GL + GUI Blender +
add-on auto-start work in the image. `--build-arg SKIP_GUI_SMOKE=1` skips it
(for a build host that forbids running Xvfb; it needs no privileges and no
GPU, only a writable `/tmp`).

Build args:

| Arg | Default | Use |
|---|---|---|
| `BLENDER_VERSION` | `4.5.18` | Blender version in URLs/labels; must match the tarball and hash |
| `BLENDER_TARBALL_SHA256` | `1109ac22…ffad` | hash verified for every candidate URL |
| `BLENDER_URLS` | download.blender.org primary + `ftp.nluug.nl` + `mirrors.aliyun.com` | space-separated fallback list; override to use another verified mirror if the build host's egress blocks these hosts |
| `MCP_FOR_BLENDER_VERSION` | `2.6.6` | PyPI version of the upstream add-on wheel |
| `MCP_FOR_BLENDER_WHEEL_SHA256` | `1210f33c…c287` | hash verified on the downloaded wheel |
| `SKIP_GUI_SMOKE` | `0` | set `1` to skip the build-time Xvfb/Blender/add-on smoke |

## Security posture

- **Loopback only.** The add-on binds `localhost:9876`; the image exposes no
  port (`EXPOSE` is deliberately absent) and the chart creates no Service/port
  for this container. The socket is unauthenticated plaintext JSON and its
  `execute_code` command runs arbitrary Python in Blender — never set
  `bind_address=0.0.0.0`/`allow_remote_connections=True`, and never route this
  container's port anywhere.
- **Non-root.** `USER 10001` (`blender`, uid/gid 10001, matching the chart's
  `runAsUser`/`runAsGroup`/`fsGroup`). Compatible with
  `readOnlyRootFilesystem: true`: the only writes are `/tmp` (emptyDir),
  `/home/blender` (emptyDir) and `/data` (shared PVC). No secrets are mounted
  into or needed by the sidecar; the API key lives only in the server container.
- **Upstream code is unmodified.** `addon.py` is byte-for-byte from the pinned
  wheel; `start_addon.py` only enables it and inspects preferences. The add-on
  includes generation/asset/telemetry code paths; our server exposes none of
  them (no update tool, no provider tools, `get_addon_status` only pings), and
  the image sets `BLENDERMCP_NO_UPDATE_CHECK=1` + `DISABLE_TELEMETRY=1`.
- **No egress needed.** Supported tools (ping/info, scene/object info, viewport
  or Cycles CPU renders, save/open/reset `.blend`, guarded `execute_code`) do
  not touch the network. Egress from the sidecar is not required; if the
  cluster applies a default-deny egress policy to the namespace, this image
  still works. (Supported-tool egress was not observed in this environment —
  verify with your egress monitor if that matters.)

## Licensing / GPL

Blender is **GPL-3.0-or-later**; the upstream `mcp-for-blender` 2.6.6 add-on is
**GPL-3.0-or-later** (code retained from ≤ 2.3.4 remains MIT). Both are
redistributed **unmodified**. Our launcher files (`Dockerfile`, `entrypoint.sh`,
`start_addon.py`) and the `blender-mcp` server are **MIT** and are not derived
from GPL code; they load the add-on through Blender's public add-on API.

Installed in the image: `/opt/blender/NOTICE`, `/opt/blender/LICENSE.mcp-for-blender`
(GPL-3.0 text from the pinned wheel), `/opt/blender/LICENSE-MIT.mcp-for-blender`.
Source links and the GPL source offer:

- Blender 4.5.18: <https://download.blender.org/source/blender-4.5.18.tar.xz>, <https://projects.blender.org/blender/blender> (tag `v4.5.18`)
- mcp-for-blender 2.6.6: <https://pypi.org/project/mcp-for-blender/2.6.6/#files>, <https://github.com/ahujasid/mcp-for-blender>

The repo-level licensing note is in [../PORTING.md](../PORTING.md) and
[../README.md](../README.md); confirm GPL redistribution with HPE legal as
noted in the deployment docs.

## Limitations / known risks

- **Software GL only.** Under Xvfb, OpenGL comes from Mesa llvmpipe
  (`LIBGL_ALWAYS_SOFTWARE=1`). Blender's UI and viewport screenshots
  (`look(mode="viewport")`, the add-on's `GPUOffScreen` path) get a GL context
  but are CPU-rendered and slow; EEVEE is slow/limited under llvmpipe. The
  server's `look(mode="camera")` uses **Cycles CPU** and is the reliable
  headless render path; viewport capture under llvmpipe still needs a real
  build/pod check.
- **GPU is not wired.** `blender.gpu > 0` in the chart only requests an
  `nvidia.com/gpu` resource; this image contains no NVIDIA userspace driver and
  the chart mounts no GPU device/EGL support, and the image forces software GL.
  Enabling GPU would need a separate GPU-enabled image (drivers, unset
  `LIBGL_ALWAYS_SOFTWARE`/`GALLIUM_DRIVER`, working EGL/CUDA device access) —
  out of scope for v0.1.0.
- **First build proves the pins.** No Docker is available in the authoring
  environment: the tarball URL(s), wheel download, apt package set, Xvfb/llvmpipe
  startup, add-on auto-start under Xvfb, and viewport capture are verified only
  as far as the build-time SHA-256 checks + `blender --version`/`ldd` gate + GUI
  smoke test prove them when the image is actually built. If
  `download.blender.org`/the mirrors/the PyPI CDN are blocked on the build
  host, pass `--build-arg BLENDER_URLS=...` and check proxy settings.
- **Unpinned base tags.** `debian:bookworm-slim` and `python:3.12-slim-bookworm`
  are tag-pinned, not digest-pinned. Pin digests on the build host if required.
- **Add-on across scene loads.** The add-on is enabled with
  `default_set=False, persistent=True`: nothing is written to userpref, and
  Blender treats it as enabled for the whole session so `reset_all()` on
  `open_scene` / `reset_scene` keeps it registered (see "How it starts"). This
  was verified against Blender 4.5 `addon_utils.check()`/`reset_all()` source,
  not against a live Blender; verify once in a live pod (save a scene, reset,
  then `get_addon_status` — the socket must still answer).
- **xvfb-run must not be PID 1.** Debian's `xvfb-run` (the revision in
  bookworm) starts Xvfb and then waits for Xvfb's `SIGUSR1`-to-parent readiness
  signal; Xvfb deliberately skips that signal when its parent is PID 1
  (`getppid() != 1`). An entrypoint that `exec`s `xvfb-run` — so it *is* the
  container's PID 1 — therefore hangs silently: Xvfb comes up and listens but
  Blender is never launched, Xvfb's own output went to `xvfb-run`'s default
  error file `/dev/null`, and the `:9876` startup probe just fails until kubelet
  kills the container at 300 s. `entrypoint.sh` runs `xvfb-run` as a child and
  `wait`s on it (Xvfb's parent is then `xvfb-run`, not PID 1) and passes
  `-e /dev/stderr` so Xvfb/xauth errors reach the pod log. The build-time GUI
  smoke does **not** catch this class: there `entrypoint.sh` runs under the
  build shell, so `xvfb-run` is never PID 1.
- **SIGTERM.** `xvfb-run` does not forward SIGTERM to Blender; on pod
  termination the container exits when kubelet's grace period ends (SIGKILL).
  Only state already written to `/data` (saved `.blend`, renders) survives; the
  in-memory scene restarts at the default startup scene. (The entrypoint's
  TERM trap passes the signal to `xvfb-run`; it still does not reach Blender.)
- **Single shared scene.** One Blender process = one scene for the whole pod;
  not multi-tenant (see the server docs).
