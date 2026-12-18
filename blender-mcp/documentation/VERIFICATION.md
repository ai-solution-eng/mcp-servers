# Verification — blender-mcp

Layer-by-layer proof that a blender-mcp deployment actually works. Replace
`<your-domain>` with the value of `ezua.virtualService.endpoint` (e.g.
`blender-mcp.<your-domain>`), `<namespace>` with the release namespace (e.g.
`blender-mcp`), and `<api-key>` with a key from the Secret. Every cluster
command is read-only except the smoke calls that deliberately create/call
tools; the smoke calls are reversible (`reset_scene`, or just a test scene).

> Shell snippets are **fish** (the operator shell): `(cmd)` is command
> substitution, `set` assigns. Under bash, use `$(cmd)` and `export`/inline
> variables; the curl and kubectl flags are identical.

## 1. Images, tags, and digests

Both images must exist in the registry **before** the first deploy; the server
and the Blender sidecar are separate images and either one missing means
`ImagePullBackOff`.

```fish
# From the repo root — chart/app/values tag lockstep:
helm show chart helm/ | grep -E '^(version|appVersion):'
grep -n 'tag:' helm/values.yaml
# expect: chart 0.1.0 / appVersion v0.1.0 / both image tags v0.1.0

# On a Docker/registry host (or the GHCR package page) — both must resolve:
docker buildx imagetools inspect ghcr.io/ai-solution-eng/blender-mcp:v0.1.0
docker buildx imagetools inspect ghcr.io/ai-solution-eng/blender-mcp-blender:v0.1.0
```

After the deployment is up, confirm what the pod actually runs (tags can be
stale only if values were overridden):

```fish
kubectl -n <namespace> get pod -l app=blender-mcp \
  -o jsonpath='{range .status.containerStatuses[*]}{.name}{"  "}{.image}{"  "}{.imageID}{"\n"}{end}'
# expect two lines: blender-mcp and blender, both ...:v0.1.0 with sha256 image IDs
```

The sidecar image's pinned inputs are **Blender 4.5.18 LTS** (Linux x64,
sha256-verified in the build) and the unmodified upstream add-on from
`mcp-for-blender` 2.6.6 — see [`../blender/Dockerfile`](../blender/Dockerfile)
and [`../blender/README.md`](../blender/README.md). The first successful build
is the proof of those pins; confirm the running versions via
`get_addon_status` (§6.1) and the sidecar logs (§3).

## 2. Local checks before deploy (repo)

```fish
cd BlenderMCP

# Chart lint + default render:
helm lint helm/
# expect: 1 chart(s) linted, 0 chart(s) failed (the 'icon is recommended' INFO is fine)
helm template blender-mcp helm/ --set ezua.virtualService.endpoint=blender-mcp.example.com | grep '^kind:'
# expect exactly: PersistentVolumeClaim, Service, Deployment, VirtualService

# Required endpoint is enforced:
helm template blender-mcp helm/ --set ezua.virtualService.endpoint= ; echo exit=$status
# expect exit=1 and: Valid .Values.ezua.virtualService.endpoint is required !

# Render storage (S3 render links, DEPLOYMENT.md §12) is off by default:
helm template blender-mcp helm/ --set ezua.virtualService.endpoint=blender-mcp.example.com \
  | grep 'BLENDER_MCP_S3_' ; echo exit=$status
# expect exit=1 (no BLENDER_MCP_S3_* env in the default render)
# Enabling requires endpoint + bucket + existingSecret; a missing one fails the render:
helm template blender-mcp helm/ --set ezua.virtualService.endpoint=blender-mcp.example.com \
  --set renderStorage.enabled=true --set renderStorage.bucket=blender-renders \
  --set renderStorage.existingSecret=blender-mcp-s3 ; echo exit=$status
# expect exit=1 and: renderStorage.endpoint is required when renderStorage.enabled is true
# Full S3 env render — 7 BLENDER_MCP_S3_* on the server container only:
helm template blender-mcp helm/ --set ezua.virtualService.endpoint=blender-mcp.example.com \
  --set renderStorage.enabled=true \
  --set renderStorage.endpoint=http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333 \
  --set renderStorage.bucket=blender-renders --set renderStorage.existingSecret=blender-mcp-s3 \
  | grep 'BLENDER_MCP_S3_'

# Example profiles render clean (g2: + ServiceMonitor + ClusterPolicy; hosted-trial: base;
# hardened overlay = g2 + hardened adds NetworkPolicy):
helm template blender-mcp helm/ -f helm/values-examples/values.g2.yaml | grep '^kind:'
helm template blender-mcp helm/ -f helm/values-examples/values.hosted-trial.yaml | grep '^kind:'
helm template blender-mcp helm/ -f helm/values-examples/values.g2.yaml \
  -f helm/values-examples/values-hardened-g2.yaml | grep '^kind:'
# The hardened overlay's probeCidrs are placeholders (10.0.0.1/32, 10.0.0.2/32) —
# replace them with the cluster's node IPs before enabling the zone.

# Server + chart tests (offline; chart tests skip if helm is absent):
/home/andrew/Code/HPE/SQLhandler/.venv/bin/python -m pytest tests -q
# expect: all passed; chart tests cover values schema, probes, env wiring, PVC, netpol, GPU, etc.
# Unit-only:  ... pytest tests/test_blender_client.py tests/test_code_guard.py tests/test_tools.py \
#             tests/test_auth.py tests/test_metrics.py tests/test_packaging.py -q
# Chart-only: ... pytest tests/test_chart.py -q
```

The deployment must not carry a Secret object: `helm template ... | grep 'kind: Secret'`
is empty (the chart never creates or inlines the key).

## 3. Pod, probes, and logs

```fish
kubectl -n <namespace> get pods -l app=blender-mcp -o wide
# expect 1 pod Running, READY 2/2 (blender-mcp + blender), no restarts
kubectl -n <namespace> rollout status deploy/blender-mcp
kubectl -n <namespace> describe pod -l app=blender-mcp
# expect no Warning events; probes as below
kubectl -n <namespace> get pvc blender-mcp-data     # Bound (or your existingClaim)
```

Probe layout (what `describe` shows):

- **MCP server** — `httpGet /healthz` on port `mcp` (9104): startup 5s × 30
  (150s), readiness 10s × 3, liveness 30s × 6. `GET /healthz` →
  `{"status":"ok","server":"blender-mcp"}`.
- **Blender sidecar** — `exec [sh -c "ss -ltn 2>/dev/null | grep -q ':9876 '"]`:
  startup 5s × 60 (300s), readiness 10s × 6, liveness 30s × 6. It checks the
  add-on's loopback listener — the only health signal for a socket that is not
  exposed. A `0/2` or `1/2` Ready pod means one of these is failing; the
  Service has no Ready endpoints and the gateway answers **503**.

```fish
kubectl -n <namespace> logs deploy/blender-mcp -c blender-mcp --tail=50
# expect the server startup banner:
#   Starting Blender MCP Server on 0.0.0.0:9104 with sse and streamable-http transport
#   SSE endpoint: http://0.0.0.0:9104/mcp
#   Streamable HTTP endpoint: http://0.0.0.0:9104/mcp
# A line 'WARNING: none of [MCP_API_KEYS, BLENDER_MCP_API_KEYS] is set —
# blender-mcp's HTTP endpoints are OPEN' means NO key reached the process —
# with the chart that cannot happen once the Secret exists; treat it as a bug.
kubectl -n <namespace> logs deploy/blender-mcp -c blender --tail=80
# expect the sidecar's own markers (prefix [blender-mcp-start]):
#   Blender 4.5.18 starting under Xvfb (DISPLAY=:99); enabling 'blender_mcp'
#   enabled add-on module 'blender_mcp' (unmodified mcp-for-blender add-on; auto-start timer armed)
#   startup script done; Blender GUI event loop is running; waiting for the add-on socket on 127.0.0.1:9876
#   addon socket accepted a connection on 127.0.0.1:9876
# Slow first boot under software GL is normal. A FATAL line here means the
# sidecar exited non-zero on purpose (missing add-on, GL/Xvfb failure, or
# non-loopback add-on preferences) -> CrashLoopBackOff instead of a silent
# unready pod; the runtime probe gives up at ~90s (45 x 2s).
```

Sidecar readiness is required for pod readiness: the MCP server can be healthy
while `/mcp` is 503 at the gateway if the Blender container is not Ready.

## 4. Endpoint alive and the auth gate

```fish
# Direct health (key-free): expect {"status":"ok","server":"blender-mcp"}
curl -sS https://<endpoint>/healthz
# In-cluster (bypasses the gateway):
curl -sS http://blender-mcp-service.<namespace>.svc.cluster.local:9104/healthz

# Unkeyed POST /mcp -> 401 + WWW-Authenticate: Bearer; body names 'unauthorized':
curl -sS -i -X POST https://<endpoint>/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | head -20
# expect: HTTP/2 401 (or 401), www-authenticate: Bearer, body
# {"error": "unauthorized: missing or invalid API key"}
```

`/` is not a UI: `curl -sS -o /dev/null -w '%{http_code}\n' https://<endpoint>/`
returns 404. The HTTP routes are `/mcp` (MCP 2.0 streamable + legacy SSE
stream), `/messages/` (legacy SSE message POST — session-id capability, see
§5.2), `/health`, `/healthz`, and optional `/metrics`.

With a key, the same unkeyed call must now answer 200 — test **both** header
forms:

```fish
set -gx MCP https://<endpoint>/mcp
set -gx KEY '<api-key>'
set -gx HDRS -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -H "X-API-Key: $KEY"

curl -sS -o /dev/null -w 'X-API-Key: %{http_code}\n' $MCP $HDRS \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
curl -sS -o /dev/null -w 'Bearer:    %{http_code}\n' $MCP \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H "Authorization: Bearer $KEY" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# expect both 200. A wrong key -> 401.
```

`/metrics` is key-free when `metrics.enabled: true` and absent (404) by default:

```fish
curl -sS -o /dev/null -w '%{http_code}\n' https://<endpoint>/metrics   # 404 by default; 200 when enabled
curl -sS https://<endpoint>/metrics | grep blender_mcp_tool_requests_total
```

## 5. MCP initialize + tools/list via curl

This server is **MCP 2.0 (protocol `2026-07-28`) and stateless** — no session
ID, no server-side handshake state — while still answering the SDK's legacy
2025-era `initialize` path on the same endpoint. Both are shown; use whichever
matches the check you are running.

### 5.1 MCP 2.0 (fleet default): `tools/list`

The modern path routes on headers that must match the body: `Mcp-Protocol-Version`
equals the `_meta` protocol version, `Mcp-Method` equals `method`, and (for
tool calls) `Mcp-Name` equals `params.name`.

```fish
curl -sS $MCP $HDRS \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

Expect a `result.tools` array of **exactly 9** definitions:
`get_addon_status`, `get_scene_info`, `get_object_info`, `look`, `list_scenes`,
`save_scene`, `open_scene`, `reset_scene`, `execute_blender_code` (each with
its input schema and annotations). A different count/name means the deployed
image is not the expected build.

### 5.2 Legacy `initialize` + `tools/list`

Do **not** send `Mcp-Protocol-Version: 2026-07-28` on these — without the
modern `_meta` envelope it is rejected (`params._meta must be an object
carrying the required 'io.modelcontextprotocol/protocolVersion' and
'io.modelcontextprotocol/clientCapabilities' envelope keys`). Omitting the
header selects the legacy path, which needs no `initialize` first (stateless)
but answers it for older clients:

```fish
# initialize -> serverInfo {name: "blender-mcp", ...}; protocolVersion is negotiated
curl -sS $MCP $HDRS \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'

# tools/list (plain JSON-RPC) -> the same 9 tools
curl -sS $MCP $HDRS \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

With `jq` installed, `... | jq -r '.result.tools[].name'` prints the names
one per line. Official MCP SDK clients send the modern headers/`_meta`
automatically; the legacy form is only a curl convenience.

**Legacy SSE transport (optional):** `GET /mcp` with
`Accept: text/event-stream` and the key returns `event: endpoint` /
`data: /messages/?session_id=<id>`; JSON-RPC POSTs go to
`/messages/?session_id=<id>` (the gateway's `/` route forwards it) and the
responses arrive on the stream. The session id is issued only on the
authenticated GET; the POST path itself is not under the `/mcp` key gate. The
MCP 2.0 streamable-HTTP path above is what fleet clients use.

## 6. Tool smoke calls

Define a small helper (plain JSON-RPC; works because the endpoint is
stateless — no initialize/session needed). It reuses `$MCP`, `$KEY`, `$HDRS`
from §4:

```fish
function mcp_call --argument-names tool arguments
    curl -sS $MCP $HDRS \
        -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"'$tool'","arguments":'$arguments'}}'
end

# Readable output if jq is installed:  mcp_call get_scene_info '{}' | jq .
```

Each result's text is in `.result.content[0].text` (JSON strings for most
tools). `look` returns **one text block by default** — the caption plus a
presigned S3 render link when render storage is configured — and two blocks
(image + caption) with `base64=true`. Error results come back as text starting
`Error: ...` with `isError` unset/false in some cases — read the text.

### 6.1 `get_addon_status` — the sidecar is reachable

```fish
mcp_call get_addon_status '{}'
```

Expect a JSON text like:

```json
{"connected": true, "host": "127.0.0.1", "port": 9876,
 "code_exec_enabled": false, "safe_mode": true, "s3_configured": false,
 "data_dir": "/data", "addon_version": "2.6.6", "addon_protocol": 21,
 "blender_version": "4.5.18"}
```

`blender_version` is whatever Blender reports for the pinned 4.5.18 LTS release;
`addon_version` is the normalised `2.6.6`; `addon_protocol` is the integer
protocol (`21` in upstream 2.6.6). `s3_configured` is `true` only when S3 render
storage is fully configured (the `renderStorage.enabled` env); with render links
on it must read `true` — see §6.3. If `connected: false`, the sidecar add-on
is not listening (see `kubectl logs -c blender` and the sidecar readiness probe,
§3); a `connected: true` with an `error` and no version keys means ping worked
but `get_addon_info` failed (restart the sidecar / check its log).

### 6.2 `get_scene_info` — the shared scene

```fish
mcp_call get_scene_info '{"limit":10}'
```

Expect JSON with `name`, `object_count`, `shown`, `objects` (name/type/
location rounded to 4 dp/dimensions/parent), `materials`, `collections`,
`active_camera`, `render_engine`, `resolution`, `frame_start`, `frame_end`,
`frame_current`, `file_path` (`null` for an unsaved scene). A fresh pod shows
Blender's startup scene (Cube, Camera, Light) — or an empty scene after
`reset_scene`. If the result carries `source: "addon_native"` + a `note`, the
server fell back to the add-on's native `get_scene_info` (max 10 objects, many
fields `null`) — still usable, but check the sidecar log for why the trusted
script failed.

### 6.3 `look` — viewport capture, camera render, and render links

`look` saves the PNG under `/data/renders/` in every mode. **By default
(`base64=false`) the result is ONE text block** — the caption plus, when render
storage is configured, a time-limited presigned link — so no image block
crosses the wire. `base64=true` adds the inline PNG image block back (the old
behaviour).

```fish
# Default: viewport capture — one text block (no image); needs working GL under Xvfb:
mcp_call look '{"mode":"viewport","max_size":512}'
# Default: camera render — one text block; reliable headless path (Cycles CPU):
mcp_call look '{"mode":"camera","max_size":512,"samples":8}'
# Inline image (old behaviour) — two blocks: image, then caption (and link when configured):
mcp_call look '{"mode":"camera","max_size":512,"samples":8,"base64":true}'
```

The files under `/data/renders/` are named
`viewport-<YYYYMMDDTHHMMSSZ>-<8hex>.png` and
`camera-<YYYYMMDDTHHMMSSZ>-<8hex>.png`. Captions:

- viewport: `Viewport screenshot saved to /data/renders/viewport-…png (<N> bytes, <W>x<H>).`
- camera: `Camera render saved to /data/renders/camera-…png (<N> bytes, <W>x<H>; <samples> samples, <seconds>s; Cycles CPU).`

**Render storage off (the chart default):** the default `look` text is the
caption plus ` No inline image was returned (base64=false) and render links are
not configured; pass base64=true to get the image inline.` `base64=true`
returns two blocks: the PNG image, then the plain caption.

**Render storage on (`renderStorage.enabled`, DEPLOYMENT.md §12):**
`get_addon_status` reports `s3_configured: true`, and the default `look` caption
ends with the link:

```text
Camera render saved to /data/renders/camera-<ts>-<hex>.png (<N> bytes, <W>x<H>; 8 samples, <S>s; Cycles CPU). Render link (valid until <YYYY-MM-DDTHH:MM:SSZ>): https://seaweedfs-s3.<your-domain>/blender-renders/renders/camera-<ts>-<hex>.png?X-Amz-...
```

Confirm the PNG is on the PVC, the mirror is in the bucket, and the link works:

```fish
# The PNG is on the PVC (always) ...
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- ls -la /data/renders
# ... and the same filename exists under the configured prefix in the bucket
# (run from the workspace root; S3_* configured as in DEPLOYMENT.md §12):
python3 SeaweedFS/s3_helper.py ls blender-renders/renders

# The presigned URL serves the PNG until its TTL expires (paste the URL from the caption):
set -l LINK "https://seaweedfs-s3.<your-domain>/blender-renders/renders/camera-<ts>-<hex>.png?X-Amz-..."
curl -sS -o /tmp/render.png $LINK
file /tmp/render.png          # PNG image data
# After linkTtlSeconds the link stops working; re-run look for a fresh one.
mcp_call get_addon_status '{}'    # -> "s3_configured": true
```

With storage on, `base64=true` returns the image block plus the caption with
the same ` Render link (valid until <expires>): <url>` suffix. Upload, presign
or S3-config failures never turn a successful render into an `Error:` result:
the caption carries ` Render link unavailable: <detail>.` (plus ` Pass
base64=true to get the image inline.` when `base64=false`), the PNG stays on
the PVC, and `get_addon_status.s3_configured` reads `false` for a
partial/malformed config.

If `viewport` returns `Error: viewport capture failed: <reason>. The 3D
viewport may be unavailable in this headless session; try look(mode="camera")
to render the active camera with Cycles instead.`, that is the expected
fallback trigger: use `mode="camera"`. A camera render failure (e.g. no active
camera in the scene) returns `Error: camera render failed: <detail>` — open a
scene that has a camera, add one via code exec (when enabled), or set
`scene.camera`. `max_size` is clamped to 200..2000 and `samples` to 1..128 in
both modes; unknown modes return `Error: unknown look mode '<mode>'; use
'viewport' or 'camera'.`

### 6.4 `get_object_info`

```fish
mcp_call get_scene_info '{"limit":5}'      # copy an object name from the result
mcp_call get_object_info '{"name":"Cube"}'
```

Expect the object's `name`, `type`, `location`, `rotation`, `scale`, `visible`,
`materials`, and (for meshes) `world_bounding_box` + `mesh` `{vertices, edges,
polygons}`. A nonexistent name returns `Error: Object not found: <name>`; an
empty name returns `Error: name is required ...`.

### 6.5 `save_scene` / `list_scenes` / `open_scene` / `reset_scene`

A full save → list → reset → open cycle, all reversible:

```fish
mcp_call save_scene '{"name":"smoke-test"}'
# expect {"saved": true, "name": "smoke-test", "path": "/data/scenes/smoke-test.blend", "bytes": N}
mcp_call save_scene '{"name":"smoke-test"}'
# expect Error: scene 'smoke-test' already exists at /data/scenes/smoke-test.blend; pass overwrite=true to replace it.
mcp_call save_scene '{"name":"smoke-test","overwrite":true}'
# expect the same success shape (existing file replaced)

mcp_call list_scenes '{}'
# expect {"count": >=1, "scenes": [{"name": "smoke-test", "path": "/data/scenes/smoke-test.blend", "size_bytes": N, "modified": "YYYY-MM-DDTHH:MM:SSZ"}]}

mcp_call reset_scene '{}'
# expect Error: confirm=true is required to reset the scene — it discards all current objects and unsaved changes. Call reset_scene again with confirm=true.
mcp_call reset_scene '{"confirm":true}'
# expect {"reset": true, "method": "read_homefile", "removed": 0}; get_scene_info then shows object_count 0

mcp_call open_scene '{"name":"smoke-test"}'
# expect Error: confirm=true is required to open a scene — it replaces the currently open scene and discards unsaved changes. Call open_scene again with confirm=true.
mcp_call open_scene '{"name":"smoke-test","confirm":true}'
# expect {"opened": true, "name": "smoke-test", "path": "/data/scenes/smoke-test.blend"};
# get_scene_info reports file_path /data/scenes/smoke-test.blend

# Negative checks (optional):
mcp_call open_scene '{"name":"does-not-exist","confirm":true}'
# expect Error: scene 'does-not-exist' not found in /data/scenes (use list_scenes to see available scenes).
mcp_call save_scene '{"name":"../escape"}'
# expect Error: invalid scene name: name must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ (letters, digits, '_', '.', '-'; no path separators; max 64 chars)
```

### 6.6 `execute_blender_code` — refusal, safe-mode rejection, allowed snippet

**A. Default posture (`tools.allowCodeExec: false`)** — the tool is registered
but refuses; no socket call, no code run:

```fish
mcp_call execute_blender_code '{"code":"import bpy\nprint(len(bpy.data.objects))"}'
# expect exactly:
# Error: execute_blender_code is disabled. Arbitrary Python execution in the Blender sidecar is off by default; the operator must set BLENDER_MCP_ALLOW_CODE_EXEC=true (chart: tools.allowCodeExec=true) after reviewing the threat model. Safe mode (BLENDER_MCP_SAFE_MODE) still applies to scripts unless explicitly disabled.
```

The refusal is audited: a `code_exec` entry with `ok: false`, `outcome: "error"`,
`reason: "disabled"`, plus `code_sha256`/`code_bytes`/`safe_mode` — no raw code
(§7).

**B. Enable code execution with safe mode on** — set in values and re-apply
(DEPLOYMENT.md §7):

```yaml
tools:
  allowCodeExec: true
  safeMode: true
```

Wait for the rollout, then: `get_addon_status` reports
`code_exec_enabled: true, safe_mode: true`.

```fish
# Safe-mode rejection: the guard fires before any socket call.
mcp_call execute_blender_code '{"code":"import os\nprint(os.getcwd())"}'
# expect: Rejected by safe mode - line 1: import of module 'os' is not allowed under safe mode
mcp_call execute_blender_code '{"code":"bpy.app.handlers"}'
# expect: Rejected by safe mode - line 1: access to dangerous Blender path 'bpy.app.handlers' is not allowed under safe mode
# (no Blender traceback; the code never ran; the rejection is audited with reason="safe_mode" and no violation text)

# Allowed snippet: ordinary bpy modelling + print -> captured stdout returned.
mcp_call execute_blender_code '{"code":"import bpy\nbpy.ops.mesh.primitive_cube_add(size=1, location=(2, 0, 0))\nprint(len(bpy.data.objects))"}'
# expect: Code executed successfully: <printed count> (e.g. 4 on the startup scene);
# then get_scene_info shows the new cube.
```

A snippet over `tools.maxCodeBytes` (65536) returns `Error: code is too large (<N>
bytes; maximum is <M> bytes).` and is audited with `reason: "too_large"`.

**C. Unrestricted mode (`tools.allowCodeExec: true`, `tools.safeMode: false`)**
— only on a deployment where you deliberately accept arbitrary Python in the
sidecar (DEPLOYMENT.md §7):

```fish
mcp_call execute_blender_code '{"code":"import os\nprint(os.getcwd())"}'
# expect: Code executed successfully: <working directory> (e.g. /data or /) — proves the gate is fully open.
```

Restore `allowCodeExec: false` (and `safeMode: true`) when done, and re-apply.

## 7. Audit trail and chain verification

Every `scene_save`, `scene_open`, `scene_reset`, and `code_exec` **attempt** —
success or refusal — appends one hash-chained line to `/data/.audit.jsonl`
(when `audit.enabled: true`, the default). The smoke calls above should have
produced: `scene_save` (one ok, one refused `reason: "exists"`, one ok with
`overwrite: true`), `scene_reset` (refused `confirm_required`, then ok),
`scene_open` (refused `confirm_required`, ok, and a `not_found` if you ran the
negative check), and `code_exec` entries (the `disabled` refusal, two
`safe_mode` rejections, and an `ok`).

```fish
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- tail -n 12 /data/.audit.jsonl
# expect each line to carry: event, tool, ok, ts (…Z), caller {key_fp, client},
# prev_sha256, plus per-event details (name/path/bytes/overwrite for scene_save;
# name/path for scene_open; method/removed for scene_reset; code_sha256/
# code_bytes/safe_mode/outcome and, on failures, a reason for code_exec).
# Expect refused entries with ok:false + reason. NEVER the raw code or the
# safe-mode violation text.
```

Verify the chain **in the pod** (the image ships `mcp_fleet_common` and
`python`):

```fish
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- \
  python -c 'import json; from mcp_fleet_common.audit import verify_audit_chain; print(json.dumps(verify_audit_chain("/data/.audit.jsonl")))'
```

Expect:

```json
{"file": "/data/.audit.jsonl", "exists": true, "entries": N, "legacy_entries": 0, "ok": true, "first_bad_line": null, "error": ""}
```

`ok: false` names the first bad line (a modified, truncated, reordered, or
blank line breaks the chain from there). Do not edit the live trail to test
this; to see a failure, copy it out and alter the copy:

```fish
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- cat /data/.audit.jsonl > /tmp/blender-audit.jsonl
# edit /tmp/blender-audit.jsonl locally, then verify the copy with the same
# verify_audit_chain(...) call pointed at the copied path.
```

Also confirm the audit file is absent when `audit.enabled: false` (the chart
renders `BLENDER_MCP_AUDIT_ENABLED="false"`) and that `audit.enabled: true`
renders the audit-file env.

## 8. Sidecar loopback-only, RBAC, and hardening

```fish
# The add-on listens on loopback ONLY — expect 127.0.0.1:9876, never 0.0.0.0 / [::] / *.
kubectl -n <namespace> exec deploy/blender-mcp -c blender -- ss -ltn
# expect a LISTEN line for 127.0.0.1:9876; there must be no 0.0.0.0:9876 / *:9876 / [::]:9876.
# (The sidecar startup fails closed if add-on prefs ever say otherwise.)

# The Service exposes ONE port (9104 named mcp); no 9876 anywhere:
kubectl -n <namespace> get svc blender-mcp-service -o yaml | grep -A6 'ports:'
kubectl -n <namespace> get endpoints blender-mcp-service

# No ServiceAccount token, non-root, read-only rootfs:
kubectl -n <namespace> get pod -l app=blender-mcp \
  -o jsonpath='{.items[0].spec.automountServiceAccountToken}{"\n"}{.items[0].spec.securityContext}{"\n"}'
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- id
# expect uid=10001 gid=10001
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- ls /var/run/secrets/kubernetes.io/serviceaccount
# expect: No such file or directory (no SA token mounted)
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- touch /app/.rotest
# expect: Read-only file system (writes are /data and /tmp only)
kubectl -n <namespace> exec deploy/blender-mcp -c blender-mcp -- touch /data/.wtest
# expect success; remove it:  ... -- rm /data/.wtest

# The sidecar cannot see the API-key Secret:
kubectl -n <namespace> exec deploy/blender-mcp -c blender -- ls /etc/mcp-keys
# expect: No such file or directory (only the server container mounts it)
```

Secret read-back (operator-only; do not paste keys into tickets):

```fish
kubectl -n <namespace> get secret blender-mcp-apikey -o jsonpath='{.data.api-keys}' | base64 -d
# expect the comma-separated key list you created (or mcp-fleet-apikeys if the example is used)
```

Optional, when the network zone is on (`networkPolicy.enabled: true`):

```fish
kubectl -n <namespace> get networkpolicy blender-mcp-netpol -o yaml
# expect policyTypes [Ingress], one port 9104 in every rule, no 9876, no egress section.
# From an authorized client namespace: /healthz answers; from a non-listed namespace: timeout.
```

## 9. Known limits of this verification

- **No image build or live Blender run in this repo session.** Docker is
  unavailable here; the Dockerfiles and pins were written and statically
  checked. The sidecar build includes a build-time GUI smoke (real
  `entrypoint.sh` + Xvfb + Blender + add-on socket, up to 60s) that fails the
  build if the add-on never listens — but the first real build, the first
  `look(mode="viewport")` capture under llvmpipe, and save/open across
  scene loads are verified only on the target cluster. `look(mode="camera")`
  (Cycles CPU) is the more reliable headless path.
- **Viewport capture is GL-dependent.** Under software GL / Xvfb the add-on's
  `GPUOffScreen` path may fail or return a blank frame; the tool steers to
  `mode="camera"`. Treat viewport as best-effort, camera as the proof of
  rendering.
- **GPU is not wired by default.** `blender.gpu: 0` and the shipped sidecar is
  CPU-only; the GPU path needs a custom CUDA image, placement, and likely
  platform licence/priority approval (DEPLOYMENT.md §6).
- **One shared scene.** These smoke calls run against the same scene every
  caller sees; do not run them against a deployment someone is actively
  modelling in unless that is acceptable. Clean up with `reset_scene` or leave
  `smoke-test.blend` on the PVC.
- **Pod termination:** `xvfb-run` does not forward SIGTERM to Blender; the
  container ends when kubelet's grace period expires (SIGKILL). Saved
  `.blend`/renders on `/data` survive; the in-memory scene restarts at
  Blender's default startup scene. `open_scene` reloads a saved scene.
- **The build-time GUI smoke does not exercise PID 1.** It runs `entrypoint.sh`
  under the build shell, so `xvfb-run` is a child there. In the pod the
  entrypoint is PID 1 and `xvfb-run` must be run as a child (never `exec`ed) or
  Xvfb skips its SIGUSR1 readiness signal and Blender is never launched — the
  sidecar then sits "running" with zero logs and the `:9876` probe fails
  (`blender/README.md` "xvfb-run must not be PID 1"). After any entrypoint
  change, confirm the `[blender-mcp-start] … addon socket accepted a connection`
  sequence and a `blender` child in `ps` in a **live pod**, not just the build.
- **Audit is best-effort** and lives on the same PVC the sidecar can write;
  `verify_audit_chain` detects editing/truncation/reordering, not a malicious
  key holder with code execution. Copy the trail to append-only storage if you
  need stronger evidence.
- **Render links are exercised offline against a stubbed S3 client.** The live
  SeaweedFS round trip — bucket exists, identity can write/read, the public
  `publicEndpoint` signs links a browser can open, and the gateway re-approves
  the changed `look` / `get_addon_status` tool pins — needs the new server image
  on the cluster (DEPLOYMENT.md §12).
- **`initialize` with the modern header but no `_meta` is invalid** — that is
  the modern protocol's envelope, not a server bug. Use §5.1 or §5.2 as shown.

## 10. Troubleshooting

The full symptom → cause → fix table is in
[DEPLOYMENT.md §10](DEPLOYMENT.md#10-troubleshooting). The ones you will hit
during verification:

| Symptom | Likely cause | Fix |
|---|---|---|
| `/healthz` 200 but `/mcp` 503 at the gateway | Pod not Ready — the Blender sidecar readiness probe (`127.0.0.1:9876`) failing | `kubectl logs ... -c blender` (look for `[blender-mcp-start]` lines / `FATAL`); check Xvfb/Blender startup; the server container can be healthy while the pod is not |
| 401 with the key you think you set | Wrong key/header, or the mounted key file is authoritative and differs from the env snapshot | Check the Secret value; retry with `X-API-Key` and `Authorization: Bearer`; rotation = update the Secret, no restart |
| 421 Misdirected Request | Request `Host` is not `MCP_HOSTNAME` / not in `MCP_EXTRA_ALLOWED_HOSTS` | Use the configured endpoint through the gateway; for in-cluster calls see DEPLOYMENT.md §2.4; changing the endpoint needs a rollout |
| `look(mode="viewport")` errors | Software GL / `GPUOffScreen` under Xvfb | Use `look(mode="camera")` |
| `look` returns a text caption only (no image block) | Expected default (`base64=false`): image bytes stay out of the model context | Pass `base64=true` in the call; enable render storage for links (DEPLOYMENT.md §12) |
| `look` caption says `Render link unavailable: ...` | S3 render storage partial/misconfigured or upload/presign failed | Check `renderStorage` values, the bucket and the `blender-mcp-s3` keys; `base64=true` still returns the image; DEPLOYMENT.md §12 |
| `get_addon_status` says `connected: false` | Sidecar add-on not up yet or not listening | Check sidecar readiness + logs; `ss -ltn` in `-c blender` |
| `helm template` fails with `endpoint is required` | `ezua.enabled: true` (default) with an empty `ezua.virtualService.endpoint` | Set the unique FQDN endpoint, or `ezua.enabled: false` for ClusterIP-only |
| Hardened overlay renders but the pod stops answering probes | `networkPolicy.probeCidrs` placeholders (10.0.0.1/32 / 10.0.0.2/32) are not the cluster's nodes | Put the real node IPs (or node CIDRs) in `probeCidrs`; `0.0.0.0/0` needs `probeExceptCidrs` |
| `verify_audit_chain` → `ok: false` at line N | Trail modified/truncated/reordered, or a second writer forked it | Preserve the file; inspect line N; restore from backup |
