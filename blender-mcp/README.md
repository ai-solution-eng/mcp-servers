# blender-mcp

Headless 3D scene creation, inspection, and rendering for LLM agents over
MCP — chart `blender-mcp` 0.1.0 for HPE Private Cloud AI (PCAI / Ezmeral
Unified Analytics), backed by a pinned Blender sidecar in the same pod.

## What it is

blender-mcp is an **MCP server** — a Model Context Protocol endpoint that
exposes tools to LLM agents — that gives an agent a live Blender scene to
inspect, render, and (when the operator opts in) script. It is a **two-container pod**:

- **`blender-mcp`** (port 9104) — our server, MIT, built in fleet style:
  MCP 2.0 streamable-HTTP + SSE at `/mcp`, mandatory API-key auth, health
  probes, opt-in `/metrics`, a hash-chained audit trail, path-confined scene
  storage, optional S3 render links, and **9 curated tools**.
- **`blender`** (sidecar, no port exposed) — **Blender 4.5.18 LTS** (the
  sha256-pinned Linux x64 release in [`blender/Dockerfile`](blender/Dockerfile);
  see [`blender/README.md`](blender/README.md)) running as a **GUI under Xvfb**,
  with the **unmodified upstream Blender add-on** (`mcp-for-blender` 2.6.6,
  GPL-3.0-or-later) auto-started on `127.0.0.1:9876`. Blender is run as a GUI
  process because upstream's add-on refuses `blender --background` (upstream
  issue #251); Xvfb is upstream's documented workaround.

The two containers share one `/data` PVC (`scenes/`, `renders/`, `.tmp/`,
`.audit.jsonl`) and talk raw JSON over a loopback-only TCP socket; nothing
outside the pod can reach the add-on socket. Optionally, the server mirrors
each `look` render into an S3-compatible bucket and returns a presigned link
(default off).

## Honest port assessment

**This is not a drop-in port of the upstream project.** `ahujasid/mcp-for-blender`
(PyPI `mcp-for-blender` 2.6.6, ~39k stars) is a **desktop-local stdio bridge
into a live Blender GUI**: one user, one open Blender session, an MCP server
launched by the desktop client, no network listener, no auth, 13 model tools
(including paid 3D generation and asset libraries), a minimal anonymous
usage telemetry record on by default (content opt-in), and safe mode opt-in
and off. It is GPL-3.0-or-later.

What this repo does instead: it keeps **the Blender-specific half** — the
upstream add-on and its JSON-over-TCP protocol — untouched inside a headless
sidecar image, and **reimplements the MCP/server half in fleet style** (MIT) as
a headless, single-scene, gateway-fronted service:

- **Survived:** live scene inspection (scene + object info), image feedback
  (`look`: viewport capture or a Cycles CPU camera render; a presigned S3 link
  by default when render storage is configured, inline PNG with `base64=true`),
  scene save / open / reset / list on the PVC, and gated Blender Python
  (`execute_blender_code`, off by default, AST safe mode on by default).
- **Dropped:** telemetry/trajectory, paid generation and cloud-render tools,
  asset libraries, the MCP Apps viewport UI, add-on self-update, guides, and the
  upstream stdio/desktop transport.
- **Inverted defaults:** code execution is **off** and safe mode is **on**
  (upstream: code on, safe mode off).

The full keep/drop analysis, with reasons and residual risks, is in
[PORTING.md](PORTING.md). The user-facing tool surface is documented in
[documentation/FEATURES.md](documentation/FEATURES.md).

## Architecture

```
┌────────────────────────────── Pod (blender-mcp) ───────────────────────────────┐
│                                                                                │
│  ┌─────────────────────────┐                  ┌─────────────────────────────┐  │
│  │  blender-mcp            │                  │  blender (sidecar)          │  │
│  │  :9104  /mcp            │◄────────────────►│  Xvfb ──► Blender 4.5.18 LTS│  │
│  │  our server (MIT)       │ no auth, loopback│  + upstream addon 2.6.6     │  │
│  │  auth, audit, code_guard│  only            │  (GPL, unmodified)          │  │
│  └───────────┬─────────────┘                  └──────────────┬──────────────┘  │
│              └───────────────────────┬───────────────────────┘                 │
│                                      ▼                                         │
│               /data PVC: scenes/, renders/, .tmp/, .audit.jsonl                │
└────────────────────────────────────────────────────────────────────────────────┘
```

## How it fits in PCAI

Deployed as chart `blender-mcp` in its own namespace (e.g. `blender-mcp`),
exposed through the PCAI Istio gateway (`ezaf-gateway`). It **depends on** an
operator-created API-key Secret, a bound PVC (the scene/renders/audit home),
and the gateway route; **nothing in the cluster depends on it** except the MCP
clients that call it. There is **no required public egress** — the server never
calls the public internet and the sidecar does not run telemetry, update
checks, or asset downloads. Optional **render links** add one in-cluster
dependency only: an existing S3 bucket and an operator-created credential
Secret when `renderStorage.enabled: true` (fleet SeaweedFS; DEPLOYMENT.md §12).

**Primary path — the PCAI gateway:** `https://blender-mcp.<cluster-domain>/mcp`,
key in `X-API-Key: <key>` or `Authorization: Bearer <key>` (plus the gateway's
SSO header if `ezua.authorizationPolicy.enabled` is on). **In-cluster
(optional):** `http://blender-mcp-service.<namespace>.svc.cluster.local:9104/mcp`
— its Host must be allowed by the DNS-rebinding pin (the chart prepends that
service DNS when `ezua` is on; with `ezua.enabled: false`, add it to
`extraAllowedHosts`; DEPLOYMENT.md §2.4).

## Capabilities — the 9 tools

| Tool | What it does | Mutates |
|---|---|---|
| `get_addon_status` | Is the sidecar reachable? Versions, protocol, code-exec/safe-mode flags, `s3_configured` (render links on), data dir. Never raises. | no |
| `get_scene_info` | Scene summary: objects (name/type/location/dimensions/parent), materials, collections, camera, engine, resolution, frame range, file path. `limit` 1–100. | no |
| `get_object_info` | One object in detail: transform, visibility, materials, bounding box, mesh counts. | no |
| `look` | See the scene: `mode="viewport"` captures the 3D viewport; `mode="camera"` renders the active camera with Cycles CPU. Saves the PNG under `/data/renders/`; by default returns one text caption — with a presigned S3 render link when render storage is configured — and with `base64=true` returns the PNG inline plus the caption. | no (writes a render) |
| `list_scenes` | List saved `.blend` files under `/data/scenes/` (server-side; no Blender call). | no |
| `save_scene` | Save the current scene to `/data/scenes/<name>.blend` (`overwrite=true` to replace). | **yes** |
| `open_scene` | Load `/data/scenes/<name>.blend` as the shared scene (`confirm=true` required — replaces unsaved work). | **yes** |
| `reset_scene` | Empty the scene to a fresh homefile (`confirm=true` required). | **yes** |
| `execute_blender_code` | Run a Blender Python snippet. **Off by default**; when enabled, AST-checked by safe mode unless `safeMode: false`. | **yes** |

Every tool returns either its JSON/text result or a user-facing `Error: …`
string; tools never leak tracebacks as protocol errors. See
[documentation/FEATURES.md](documentation/FEATURES.md) for arguments, return
shapes, error cases, audit events, and the safe-mode policy table.

## Security posture

- **API key is mandatory.** The chart wires `BLENDER_MCP_API_KEYS` +
  `BLENDER_MCP_API_KEYS_FILE` unconditionally from `apiKey.existingSecret`
  (default `blender-mcp-apikey`, key `api-keys`) and never creates or inlines a
  key: a missing Secret is `CreateContainerConfigError`; an empty key file is
  authoritative-empty → **401**. Only `/health`, `/healthz` (and `/metrics` when
  enabled) are key-free. Rotate with a comma list — the mounted file re-reads
  per request, no restart.
- **Code execution is OFF by default.** `tools.allowCodeExec: false` keeps
  `execute_blender_code` registered but refusing with an actionable
  `Error: execute_blender_code is disabled…` message. Enabling it is an
  explicit operator act and means **arbitrary Python in the Blender
  container** — the same bargain as applygate writes and k8s-mcp exec.
- **Safe mode is ON by default.** `tools.safeMode: true` runs our MIT AST guard
  (`code_guard.py`) on every `execute_blender_code` snippet before it reaches
  Blender: allowlisted imports and builtins, no dunder/escape hatches, no
  process/network modules, no persistence handlers. Violations return
  `Rejected by safe mode - line N: <reason>` without touching the socket. It is
  a **prompt-injection guard, not a sandbox** — `bpy` file/render operators
  still touch the filesystem, and the pod boundary is the real isolation.
- **One shared scene.** Stateless MCP transport, stateful backend: every caller
  of a deployment shares one Blender process and one open scene at a time, and
  one command runs at a time. There is no per-user isolation or session model.
  Treat a deployment as single-tenant or give each consumer its own release.
  `replicaCount` is 1.
- **Render links are opt-in and private.** With `renderStorage.enabled: true`
  the **server** container uploads each `look` PNG to the operator-configured
  S3-compatible bucket (fleet SeaweedFS, in-cluster endpoint) and returns a
  presigned GET link; the sidecar never sees the S3 credentials, the chart
  never creates the bucket or inlines the keys, and both the bucket and the
  credential Secret must pre-exist. A presigned link is a **capability URL** —
  anyone holding it can fetch that render until `linkTtlSeconds` expires; the
  API key is not checked on that GET. The copy stays in the bucket and on the
  PVC after the link expires; `look` is not audited.
- **Hardened pod.** uid/gid 10001, read-only root filesystem, all capabilities
  dropped, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`,
  `automountServiceAccountToken: false` (no Kubernetes API access). Writable
  paths: the `/data` PVC, `/tmp`, and the sidecar's home (emptyDirs).
- **The add-on socket is loopback-only.** The sidecar binds `127.0.0.1:9876`;
  there is no Service port or containerPort for it. Ingress reaches only
  `/mcp` on 9104. The sidecar readiness probe checks that the loopback
  listener exists.
- **No public egress is required.** Neither container calls the public internet
  for normal operation: no telemetry, no PyPI update check, no downloads.
  Optional render links add **in-cluster** egress only — the server container
  reaches the configured S3 endpoint (the fleet SeaweedFS S3 Service) and signs
  links for the public host locally; the caller's browser fetches the link.
  (The optional NetworkPolicy is ingress-only; if you enable code execution and
  need egress closed, enforce that at the namespace/cluster level.)
- **Audit trail.** `save_scene`, `open_scene`, `reset_scene`, and
  `execute_blender_code` append to a hash-chained JSONL trail at
  `/data/.audit.jsonl` with the caller's key fingerprint (never the key);
  `code_exec` records the code's SHA-256 and size — **never the code**.
  Refusals/rejections are recorded too (`ok: false`, fixed `reason`). Verify
  with `verify_audit_chain` (VERIFICATION.md §7).
- **GPL boundary.** Server, chart, code guard, and docs are MIT. The sidecar
  image carries GPL-3.0-or-later Blender and the unmodified GPL-3.0-or-later
  upstream add-on; no upstream server code is copied into the MIT server.
  Notices and source links: `blender/README.md`.

## Chart values at a glance

Full walkthrough: [documentation/DEPLOYMENT.md](documentation/DEPLOYMENT.md).

| Group | Default | Notes |
|---|---|---|
| `apiKey.existingSecret` / `.existingSecretKey` (**required**) | `blender-mcp-apikey` / `api-keys` | Operator-created Secret; never a literal key in values. Missing → `CreateContainerConfigError`; empty → 401. |
| `ezua.virtualService.endpoint` (**required**) | `blender-mcp.${DOMAIN_NAME}` | Public hostname; also `MCP_HOSTNAME` (DNS-rebinding pin). |
| `tools.allowCodeExec` / `safeMode` / `maxCodeBytes` | `false` / `true` / `65536` | Code-exec gate, AST guard, size cap. |
| `renderStorage.*` | `enabled: false`; endpoint/bucket/Secret `""`, prefix `renders/`, TTL `3600` | Optional S3 render links: `look` uploads each PNG and returns a presigned GET URL; bucket + credential Secret are operator-created (DEPLOYMENT.md §12). |
| `persistence.*` | enabled, 10Gi, RWO, `/data` | Scenes, renders, audit; `existingClaim` supported; g2 uses RWX `gl4f-filesystem`. |
| `blender.*` | `-blender:v0.1.0`, 500m/1Gi → 4 CPU/8Gi, timeout 180s, `gpu: 0` | Sidecar image, sizing, socket timeout, optional GPU. |
| `resources` / `securityContext` / `containerSecurityContext` | 100m/128Mi → 1 CPU/512Mi; uid 10001, ro rootfs | Server sizing and hardening. |
| `networkPolicy.*`, `metrics.*`, `podDisruptionBudget.*`, `kyverno.*`, `ezua.authorizationPolicy.*` | off (SM sub-toggle on) | Additive: ingress zone, `/metrics`+ServiceMonitor, PDB, vendor labels, gateway SSO. |
| `extraAllowedHosts` | `[]` | Extra Host allowlist entries beyond the endpoint and the auto-prepended own-service DNS. |

## Deploy on PCAI (one screen)

1. **Prerequisites:** create the API-key Secret (mandatory; create the
   namespace first if it does not exist yet) — and, only if you will enable
   render links, the S3 bucket and `blender-mcp-s3` Secret (DEPLOYMENT.md
   §12); confirm a StorageClass/PVC and the gateway endpoint; build and push
   **both** images (`./automation.sh 0.1.0` on a Docker host — both are
   required; see DEPLOYMENT.md §2).
2. **Import** the packaged chart once into the PCAI catalog.
3. **Create the deployment** from the catalog entry and open the Helm Values
   editor.
4. **Paste values** — start from `helm/values-examples/values.g2.yaml` or
   `values.hosted-trial.yaml` (full documents), adjust the placeholders the
   file calls out (e.g. `<cluster-domain>`), keep `${DOMAIN_NAME}` as-is.
5. **Apply and verify** per [documentation/VERIFICATION.md](documentation/VERIFICATION.md):
   both containers Ready, `/healthz` 200, unkeyed `/mcp` 401 and keyed `/mcp`
   200, `get_addon_status` connected, one `look` result (a presigned link when
   render storage is on; `base64=true` for the inline image), and one audit entry.
   With render links on, also re-approve the changed `look` / `get_addon_status`
   tool pins in the gateway (DEPLOYMENT.md §12.3).

## Prerequisites at a glance

| Prerequisite | Purpose | What breaks without it |
|---|---|---|
| API-key Secret (`blender-mcp-apikey`, key `api-keys`, or the fleet `mcp-fleet-apikeys`) | Key gate on `/mcp` | Pod `CreateContainerConfigError`; a missing/empty key does not open the endpoint |
| PVC + StorageClass (`persistence.*`, 10Gi at `/data`) | Scenes, renders, `.tmp`, audit trail | No scene storage/audit; pod may not start or every write fails EACCES |
| Istio gateway + `ezua.virtualService.endpoint` | Public MCP path and the `MCP_HOSTNAME` pin | VirtualService fails to render; unresolved `${DOMAIN_NAME}` matches nothing |
| Both images pushed (`blender-mcp`, `blender-mcp-blender`) | Server + headless Blender sidecar | `ImagePullBackOff`; first rollout of a new large image was not pre-tested |
| prometheus-operator CRDs (only with `metrics.enabled: true`) | ServiceMonitor scraping | Render fails on the unknown kind |
| S3 bucket + `blender-mcp-s3` Secret (only with `renderStorage.enabled: true`) | Presigned render links for `look` | Render fails if `endpoint`/`bucket`/`existingSecret` is empty; missing Secret → `CreateContainerConfigError`; missing bucket or bad creds → `Render link unavailable: ...` in the `look` caption (the PNG is still on the PVC) |

## Day-2

- **Upgrade** — import the newer chart, re-apply values (DEPLOYMENT.md §5);
  the PVC, saved scenes, renders, and audit trail survive. After a restart,
  `open_scene` reloads a saved `.blend`; `list_scenes` shows what is on the PVC.
- **Render links (new server image + values + re-pin)** — `look`'s new `base64`
  argument / link behaviour and `get_addon_status.s3_configured` change those
  tools' definitions. The old `v0.1.1` server image ignores `renderStorage`, and
  the gateway runs with `toolPinMode: block`: after rolling out the new server
  image and the `renderStorage` values, **re-approve `look` and
  `get_addon_status`** in the gateway's **Tool-definition pins** card — they are
  withheld until then. Unlike the `tools.allowCodeExec` env flip, which changed
  no definition. Steps: DEPLOYMENT.md §12.3.
- **Large scripts through the PCAI gateway** — the gateway's MCP argument
  policy refuses any EXEC-class argument (`code`, `command`, …) over 64 tokens
  with `arguments-too-complex` unless `blender-mcp.execute_blender_code` is in
  `settings.mcp.argPolicy.exempt` (`PCAI_LLM/helm/local/values.g2.yaml`, env
  `PCAI_LLM_MCP_ARG_POLICY_EXEMPT`). The SE-G2 site now exempts it, so a full
  bpy build script (e.g. the ~14 KB Moon Outpost scene) runs in one call;
  BlenderMCP's own controls (`tools.allowCodeExec`, safe-mode AST, isolated
  sidecar pod, no cluster RBAC) remain the boundary. See DEPLOYMENT.md §7.
- **Health** — `GET /healthz` → `{"status":"ok","server":"blender-mcp"}`;
  logs on `-c blender-mcp` and `-c blender`; sidecar readiness is the loopback
  9876 listener.
- **Rotate the key / watch the trail** — append to the comma list in the
  Secret (mounted file is live; no restart); audit is at `/data/.audit.jsonl` —
  verify the hash chain with VERIFICATION.md §7.
- **Uninstall** — delete the deployment from the PCAI UI; the PVC and the
  operator-created Secret stay until deleted.
- **Troubleshooting** — [DEPLOYMENT.md §10](documentation/DEPLOYMENT.md)
  (sidecar probes, viewport → camera, 421, 401, EACCES, render timeouts, crash
  loops, image pull).

## Limitations and what is not ported

| Not in this port | Why |
|---|---|
| Upstream stdio transport / desktop-launched MCP process | Fleet is stateless streamable-HTTP behind the gateway; stdio has no auth or shared reachability. |
| `generate_3d`, `generate_gaussian_world`, `generate_image`, `generate_video`, `render_cloud` | Paid third-party or Premium services, API keys, uploads of prompts/scenes, egress; GPL server code not copied. |
| `search_assets`, `import_asset` | Third-party asset APIs and downloads, egress, prompt-injection surface. |
| MCP Apps viewport UI (`open_viewport`, `viewport_*`, `search_mentions`, `ui://…`) | Needs an MCP-Apps-capable client and live UI session; `look` saves PNGs to `/data/renders/` and returns presigned S3 links by default when render storage is on (inline PNG with `base64=true`). |
| `get_addon_status(update=true)` self-update | Model-triggerable subprocess that rewrites add-on files and downloads from PyPI; container images are immutable — update = rebuild image. |
| Telemetry, trajectory feedback, `disable_telemetry`, `record_trajectory_feedback`, consent prompts | Phones home by default; no egress and no third-party data flows. |
| `look` modes `angles`, `frames`, `image`, shading/hide-overlays options | Kept `viewport` and `camera`; camera render is Cycles CPU. Multi-tile/interactive modes are out of scope for a synchronous service. |
| Resources (`blender://object|material|collection`), guides, context log | No resource surface; object info is a tool; guides were off upstream. |
| Interactive multi-user session / per-user scenes | One Blender process per pod, one shared scene; see Security posture. |
| GPU rendering by default | Cluster GPUs are scarce and licence-gated; CPU Cycles is the default path. GPU needs a CUDA-enabled image and values opt-in. |

## Documentation map

| File | The question it answers |
|---|---|
| [PORTING.md](PORTING.md) | Why a literal port was rejected, what was kept/dropped, residual risks. |
| [documentation/FEATURES.md](documentation/FEATURES.md) | Every tool's args/returns/errors, safe-mode policy, state model, `/data` layout, audit, upstream comparison. |
| [documentation/DEPLOYMENT.md](documentation/DEPLOYMENT.md) | Secrets, PVC, images, values walkthrough, code-exec enablement, GPU, network zone, backup, troubleshooting. |
| [documentation/VERIFICATION.md](documentation/VERIFICATION.md) | Layer-by-layer proof: images, chart, probes, auth, MCP handshake, tool smoke calls, audit chain, loopback check. |
| [helm/values.yaml](helm/values.yaml) | Every chart key with its default and inline comments. |
| [helm/values-examples/README.md](helm/values-examples/README.md) | Which paste-ready values file matches the target. |
| [blender/README.md](blender/README.md) | Sidecar image: pinned Blender/add-on versions, GPL notices, build details. |

## Developing locally

**Not the deployment path.** The server and its tests run offline — no
Blender, no network, no cluster; a fake add-on TCP server stands in for Blender:

```fish
cd BlenderMCP
python -m pytest tests -q          # any venv with pytest + mcp/starlette/uvicorn/PyYAML/httpx

# stdio (local MCP clients) — or HTTP + SSE (fleet default) on port 9104:
env PYTHONPATH=src:. python -m blender_mcp.server --transport stdio
env PYTHONPATH=src:. python -m blender_mcp.server --transport streamable-http sse --host 127.0.0.1 --port 9104
```

Chart checks: `helm lint helm/` and `helm template blender-mcp helm/ --set
ezua.virtualService.endpoint=blender-mcp.example.com`. Running against a real
Blender requires the sidecar image built on a Docker host (`blender/`; see
`blender/README.md`).

## License

- **Server, chart, AST guard, and documentation in this repository: MIT.**
- **Sidecar image: GPL-3.0-or-later.** It carries Blender (GPL-3.0-or-later)
  and the unmodified upstream add-on from `mcp-for-blender` 2.6.6
  (GPL-3.0-or-later; notices and source links in `blender/` and
  `blender/README.md`). No upstream server code is copied into the MIT
  server; the containers talk only over the documented loopback JSON protocol.