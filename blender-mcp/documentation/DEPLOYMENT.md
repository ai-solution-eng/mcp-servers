# Deployment — blender-mcp on PCAI

## 1. The deployment contract

Deployment on PCAI (HPE Private Cloud AI / Ezmeral Unified Analytics) is
values-driven. The chart is **packaged and imported into the PCAI catalog
once**; the deployment is created from it, and every knob below is set in the
chart's **Helm Values** editor (or via the PCAI API) and re-applied. PCAI
resolves `${DOMAIN_NAME}` in the `ezua` values before rendering. There is
deliberately no `helm install`/`kubectl apply` runbook here — that is not how
PCAI deployments happen (the plain-Helm path is the developer path; see the
values-examples README).

**What PCAI does for you:** resolves `${DOMAIN_NAME}`, creates the target
namespace, installs via its controller, and routes the gateway host
(`blender-mcp.${DOMAIN_NAME}`) to the deployment's VirtualService: `/mcp` →
the MCP server on 9104, and `/` → the same service (there is no web UI at `/`
— 404; the `/` route carries `/healthz`/`/health` smoke tests, `/metrics` when
enabled, and the legacy SSE message path `/messages/`).

**What you must do out-of-band**, because it cannot be a value:

- **Create the API-key Secret** in the release namespace (§2.1) — the chart
  never creates or inlines a key.
- **Build and push BOTH images** (§2.2) — the server and the Blender sidecar
  are two images; neither exists in a registry until you push it.
- **Provide the PVC/StorageClass** (§2.3) and the gateway endpoint (values).
- **Optionally, enable render links via S3** (§12): an existing S3 bucket and
  an operator-created S3 credential Secret (`blender-mcp-s3`); off by default,
  and the chart never creates either.
- **GPU only if you opt in** (§6): CPU-first; the shipped sidecar image is
  CPU-only.

**Upgrade** = import the new chart version, keep the values, re-apply (§5).

## 2. Prerequisites

### 2.1 Secrets the operator creates

| Secret | Keys | Consumed by | Why it exists | Fails how without it | Create with |
|---|---|---|---|---|---|
| `blender-mcp-apikey` (chart default; the fleet convention `mcp-fleet-apikeys` works too — set `apiKey.existingSecret`) | `api-keys` (comma-separated list) | `templates/deployment.yaml` → `BLENDER_MCP_API_KEYS` (secretKeyRef, no `optional`) + mounted at `/etc/mcp-keys/api-keys` → `BLENDER_MCP_API_KEYS_FILE` | Every MCP route (`/mcp`) requires a key. The server can render and — when enabled — run arbitrary Python in the pod; `execute_blender_code` is gated, but the API key is the mandatory edge. The mounted **file is the live source** (kubelet refreshes it in place); the env value is the startup fallback. | Pod sits in **`CreateContainerConfigError`** from the first schedule — the chart references the Secret unconditionally. A Secret present but **empty** (`api-keys` value `""`) is authoritative-empty: `/mcp` answers **401** for everyone (fail-closed), it does **not** open the endpoint. | `kubectl -n <ns> create secret generic blender-mcp-apikey --from-literal="api-keys=(openssl rand -hex 32)"` |
| `blender-mcp-s3` — **only when `renderStorage.enabled`**; name set by `renderStorage.existingSecret` | `accessKey` / `secretKey` (override the names with `renderStorage.existingSecretKeyAccess` / `.existingSecretKeySecret`) | `templates/deployment.yaml` → `BLENDER_MCP_S3_ACCESS_KEY` / `BLENDER_MCP_S3_SECRET_KEY` (`secretKeyRef`, no `optional`) on the **server** container | S3 credentials for render links: the server uploads each `look` PNG to `renderStorage.bucket` and signs a GET link for `renderStorage.publicEndpoint`. The chart never creates the bucket and never inlines S3 keys (the values hold only the Secret name). | Render fails when enabled with `existingSecret` empty; a named-but-missing Secret puts the pod in **`CreateContainerConfigError`**. A missing bucket or bad creds surfaces as `Render link unavailable: ...` in the `look` caption (the PNG still lands on the PVC). | `kubectl -n <ns> create secret generic blender-mcp-s3 --from-literal=accessKey=... --from-literal=secretKey=...` (full extraction from the SeaweedFS identity Secret in §12) |

> Fish snippets in this document use fish syntax (`(cmd)` command
> substitution). Under bash, write `$(cmd)` instead.

If the namespace does not exist yet (first PCAI deploy creates it), either
create it first — `kubectl create namespace blender-mcp` (PCAI's namespace
creation tolerates an existing namespace) — or apply once, then create the
Secret; the pod stays `CreateContainerConfigError` until the Secret exists and
recovers on kubelet's next retry without a values change.

**Rotation (zero downtime):** edit the Secret to `api-keys=<new>,<old>`
(comma list), roll clients to the new key, then drop the old one. The mounted
file re-reads per request; no pod restart is needed. `kubectl -n <ns> create
secret ... --dry-run=client -o yaml | kubectl apply -f -` updates it in place.
Emptying the key file revokes every key immediately (and closes `/mcp` with
401).

`/health`, `/healthz`, and (when enabled) `/metrics` stay key-free. There is
no console and no other HTTP route to protect.

### 2.2 Images must exist before the first deploy

| Image | Built from | Used by |
|---|---|---|
| `ghcr.io/ai-solution-eng/blender-mcp:v0.1.0` | repo root `Dockerfile` | MCP server container (port 9104) |
| `ghcr.io/ai-solution-eng/blender-mcp-blender:v0.1.0` | `blender/Dockerfile` | Blender + Xvfb + upstream add-on sidecar (loopback 9876) |

**Both are required and neither is published by this repo session** (no Docker
socket here). On a Docker host, from the repo root:

```fish
./automation.sh 0.1.0
```

That one command bumps versions, builds and pushes **both** images, packages
the chart with `helm-p`, and prunes old archives. To build/push manually
(same tags):

```fish
docker buildx build -t ghcr.io/ai-solution-eng/blender-mcp:v0.1.0 . --push
docker buildx build -t ghcr.io/ai-solution-eng/blender-mcp-blender:v0.1.0 blender --push
```

The sidecar build installs **Blender 4.5.18 LTS** (Linux x64, sha256-pinned;
see [`../blender/Dockerfile`](../blender/Dockerfile)) and the upstream
`mcp-for-blender` 2.6.6 add-on at build time (network needed on the build host;
exact sources, hashes, and fallback mirrors are in `blender/Dockerfile` and
[`../blender/README.md`](../blender/README.md)). The build **fails closed** on a
download error or hash mismatch, and runs a build-time GUI smoke (real Xvfb +
Blender + add-on socket, up to 60s) that fails the build if the add-on never
listens — so the first build is the earliest proof of the pins and the headless
boot. `--build-arg SKIP_GUI_SMOKE=1` skips the smoke on a build host that forbids
running Xvfb. **The smoke does not exercise the pod's PID-1 path**: there
`entrypoint.sh` runs under the build shell, so `xvfb-run` is a child; in the pod
the entrypoint is PID 1 and `xvfb-run` must be run as a child (never `exec`ed)
or Xvfb skips its SIGUSR1 readiness signal and Blender is never launched — see
[`../blender/README.md`](../blender/README.md) "xvfb-run must not be PID 1".
GPL notices and source links ship in `blender/` and in the image.

If either GHCR package is **private**, create a pull secret and list it in
`imagePullSecrets`; public packages pull anonymously.

```fish
kubectl -n blender-mcp create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io --docker-username=<gh-user> \
  --docker-password=<gh-PAT-with-read:packages>
```

### 2.3 Storage — one PVC for scenes, renders, and the audit trail

`persistence.*` renders a PVC named `<deployment.name>-data` (default
`blender-mcp-data`) and mounts it at `persistence.mountPath` (`/data`) in
**both** containers. It holds:

- `scenes/` — saved `.blend` files (`save_scene` / `open_scene` / `list_scenes`);
- `renders/` — `look` outputs (`viewport-*.png`, `camera-*.png`); the PNG stays
  here even when render storage mirrors it to S3 (§12);
- `.tmp/` — transient viewport screenshots (written by the sidecar, copied and
  deleted by the server);
- `.audit.jsonl` — the hash-chained audit trail (`audit.enabled: true`).

| Key | Default | Notes |
|---|---|---|
| `persistence.enabled` | `true` | `false` mounts an `emptyDir` instead — scenes/renders/audit vanish with the pod; throwaway only. |
| `persistence.existingClaim` | `""` | Use an operator-created PVC and suppress `templates/pvc.yaml`. |
| `persistence.storageClassName` | `""` (cluster default) | The G2 example pins `gl4f-filesystem`. |
| `persistence.accessModes` | `[ReadWriteOnce]` | RWO is enough for the single replica (`replicaCount: 1`). Each replica runs its own Blender sidecar and scene state, so a shared volume does not merge scenes; use RWX only if another workload (e.g. workbench) must read scenes/renders. |
| `persistence.size` | `10Gi` | Renders and `.blend` files add up; size for your workload; shrinking is not supported. |
| `persistence.mountPath` | `/data` | Must match what the server uses; `BLENDER_MCP_DATA_DIR` is rendered from it. |

`fsGroup: 10001` (chart default) makes the volume group-writable by uid 10001 —
keep it, or every write fails EACCES. Writability check:

```fish
kubectl -n blender-mcp exec deploy/blender-mcp -c blender-mcp -- touch /data/.wtest
kubectl -n blender-mcp exec deploy/blender-mcp -c blender-mcp -- rm /data/.wtest
```

No init containers: the server creates `/data/scenes`, `/data/renders`, and
`/data/.tmp` on startup and lazily; the sidecar only writes under `/data` when
the server tells it to.

**S3 render storage is a mirror, not a replacement.** With
`renderStorage.enabled: true` (§12) `look` writes the PNG under `/data/renders/`
first and then uploads the same bytes to
`<renderStorage.bucket>/<renderStorage.prefix><filename>`; an upload failure
leaves the PVC copy in place and reports `Render link unavailable: ...` in the
caption. The PVC remains the primary store and the backup unit (§5.3).

### 2.4 Gateway exposure

The chart renders a `VirtualService` on `istio-system/ezaf-gateway` when
`ezua.enabled` and `ezua.virtualService.enabled` are true (both default true):
`/mcp` and `/` route to `blender-mcp-service.<ns>.svc.cluster.local:9104`
with `timeout: 660s`. The endpoint must be a unique host per release and
**doubles as `MCP_HOSTNAME`**, the DNS-rebinding Host pin read once at server
startup (changing the endpoint requires a rollout).

| Key | Default | Notes |
|---|---|---|
| `ezua.enabled` | `true` | `false` → ClusterIP-only, no VirtualService, no `MCP_HOSTNAME`. |
| `ezua.domainName` | `${DOMAIN_NAME}` | Informational only — no template reads it. |
| `ezua.virtualService.enabled` | `true` | Gate for the VirtualService itself. |
| `ezua.virtualService.endpoint` | `blender-mcp.${DOMAIN_NAME}` | Required whenever `ezua.enabled`; render fails if emptied. |
| `ezua.virtualService.istioGateway` | `istio-system/ezaf-gateway` | Shared EZAF gateway. |
| `ezua.virtualService.timeout` | `660s` | Keep above `blender.timeoutSeconds` (180s) so a slow render is not cut at the edge before the socket timeout fires. |
| `ezua.authorizationPolicy.enabled` | `false` | Optional oauth2-proxy SSO gate at the gateway (prometheus-mcp pattern). Off by default: rotating SSO tokens are painful for machine MCP callers; the API key is the default boundary. |
| `extraAllowedHosts` | `[]` | Extra DNS-rebinding Host allowlist entries (verbatim or `host:*`). The release's own service DNS is auto-prepended when transport security is active. |

**The 421 class:** when `ezua` is enabled, the chart renders `MCP_HOSTNAME=<endpoint>` and
`MCP_EXTRA_ALLOWED_HOSTS=blender-mcp-service.<ns>.svc.cluster.local:*[,extras]`
so the gateway's public Host and the in-cluster relay Host are both accepted.
With `ezua.enabled: false` and no `extraAllowedHosts`, the SDK's implicit
loopback-only protection applies — an in-cluster client using the Service DNS
gets **421 Misdirected Request**; set `extraAllowedHosts` to include
`blender-mcp-service.<ns>.svc.cluster.local:*` (and any other client Host) in
that mode.

### 2.5 Optional platform pieces

| Object | Gate | What it needs |
|---|---|---|
| ServiceMonitor | `metrics.enabled: true` **and** `metrics.serviceMonitor: true` | prometheus-operator CRDs in the cluster. Scrapes port `mcp`, path `/metrics`, `interval` (default 30s). The `/metrics` route is key-free. If a NetworkPolicy is on, the scraped namespace must be in `networkPolicy.authorizedClients.namespaces`. |
| AuthorizationPolicy | `ezua.authorizationPolicy.enabled: true` | oauth2-proxy/SSO at the gateway; `namespace` (default `istio-system`) and `providerName` (default `oauth2-proxy`). |
| Kyverno ClusterPolicy | `kyverno.enabled: true` | Kyverno CRDs. Pre-install hook stamping `hpe-ezua/*` vendor labels; the chart also stamps them natively on Deployment/Pod/Service/VS/NetworkPolicy metadata. Off by default so clusters without Kyverno still install. |
| NetworkPolicy | `networkPolicy.enabled: true` | See §7. |
| PodDisruptionBudget | `podDisruptionBudget.enabled: true` | `minAvailable: 1` pins the single-replica pod through a drain; raise `replicaCount` (each replica runs its own sidecar/scene) before relying on it for HA. |

### 2.6 External dependencies

**None for the core tools.** With render storage off (the chart default),
neither container needs internet egress for `get_addon_status`,
`get_scene_info`, `get_object_info`, `look`, `list_scenes`, `save_scene`,
`open_scene`, `reset_scene`, or `execute_blender_code` (code execution works on
what is in the pod). The sidecar's upstream PyPI update check is disabled
(`BLENDERMCP_NO_UPDATE_CHECK=1`); no telemetry is emitted.

**Render links add one operator-configured in-cluster dependency, not public
egress.** With `renderStorage.enabled: true` the server container needs network
reach to `renderStorage.endpoint` (the SeaweedFS S3 Service, typically
`http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333`); signing the link for
`renderStorage.publicEndpoint` is local and makes no network call, and the
caller's browser fetches the presigned URL. No public-internet egress is added
by this server.

| Dependency | Needed for | How to prove |
|---|---|---|
| The sidecar listening on loopback 9876 | Everything except `list_scenes` | `get_addon_status` → `connected: true`; sidecar readiness probe (`ss -ltn | grep ':9876 '`); `kubectl logs ... -c blender` |
| The GPU node + CUDA-enabled sidecar image + licence/priority approval | GPU rendering only (§6) | Not required by default; validate with the platform owner first |
| Prometheus stack | `/metrics` scraping only | `kubectl -n <ns> exec deploy/blender-mcp -c blender-mcp -- wget -qO- http://127.0.0.1:9104/metrics` (or port-forward) |
| S3-compatible object store (fleet SeaweedFS S3) + existing bucket + `blender-mcp-s3` Secret | Render links only (`renderStorage.enabled: true`, §12) | `get_addon_status` → `s3_configured: true`; `look` caption carries `Render link (valid until ...): ...`; object exists under `blender-renders/renders/` (`python3 SeaweedFS/s3_helper.py ls blender-renders/renders`) |

## 3. Values

Every key, default, and inline comment lives in
[`../helm/values.yaml`](../helm/values.yaml). The walkthrough below is the
operator view. Paste-ready full documents live in
[`../helm/values-examples/`](../helm/values-examples/README.md).

### 3.1 Required

| Key | Why it is required |
|---|---|
| `apiKey.existingSecret` / `.existingSecretKey` | The operator-created Secret (default `blender-mcp-apikey` / `api-keys`); the chart never creates or inlines a key. Missing → `CreateContainerConfigError`; empty → 401 fail-closed. See §2.1. |
| `ezua.virtualService.endpoint` | Full public hostname (default `blender-mcp.${DOMAIN_NAME}`); unique per release; also `MCP_HOSTNAME`. Render fails if `ezua.enabled: true` and the endpoint is empty. |

`renderStorage.endpoint`, `renderStorage.bucket` and `renderStorage.existingSecret`
are required **only when `renderStorage.enabled: true`** — an empty one fails the
render with `renderStorage.<key> is required when renderStorage.enabled is true`.
The feature is off by default (§12).

```yaml
apiKey:
  existingSecret: blender-mcp-apikey   # or mcp-fleet-apikeys
  existingSecretKey: api-keys
ezua:
  enabled: true
  domainName: "${DOMAIN_NAME}"
  virtualService:
    enabled: true
    endpoint: "blender-mcp.${DOMAIN_NAME}"
    istioGateway: "istio-system/ezaf-gateway"
    timeout: 660s
```

### 3.2 Optional values (all have defaults)

**Code execution (`tools.*`) — the part to decide deliberately:**

| Key | Default | Meaning |
|---|---|---|
| `tools.allowCodeExec` | `false` | Master switch for `execute_blender_code`. `false` = tool registered but refuses with a clear error. `true` = arbitrary Python in the Blender sidecar container. |
| `tools.safeMode` | `true` | AST guard on `execute_blender_code` (prompt-injection guard, **not** a sandbox). Default ON — safer than upstream's opt-in default. Only relevant when `allowCodeExec` is true. |
| `tools.maxCodeBytes` | `65536` | Hard code-size cap, enforced in both modes. |

**Blender sidecar:**

| Key | Default | Meaning |
|---|---|---|
| `blender.image.repository` / `.tag` / `.pullPolicy` | `ghcr.io/ai-solution-eng/blender-mcp-blender` / `v0.1.0` / `IfNotPresent` | Sidecar image (Blender + Xvfb + upstream add-on). Keep the tag in lockstep with `Chart.yaml` `appVersion`. |
| `blender.timeoutSeconds` | `180` | Socket command timeout (`BLENDER_MCP_TIMEOUT_SECONDS`); one command in flight at a time, so a long camera render can hold the whole timeout. Keep below `ezua.virtualService.timeout` (660s). |
| `blender.gpu` | `0` | `0` = no `nvidia.com/gpu` resource. `> 0` adds `nvidia.com/gpu: <n>` under the sidecar's **limits** only. Needs a GPU-capable image and node placement — see §6. |
| `blender.resources` | requests `500m`/`1Gi`, limits `4`/`8Gi` | Blender under Xvfb is the heavy half; raise for large scenes/renders. |

**MCP server / workload / images:**

| Key | Default | Meaning |
|---|---|---|
| `deployment.name` / `appName` / `replicaCount` | `blender-mcp` / `blender-mcp` / `1` | Object naming and scale. Keep `replicaCount: 1` for a shared scene: each replica runs its own Blender and its own in-memory scene. |
| `image.repository` / `.tag` / `.pullPolicy` | `ghcr.io/ai-solution-eng/blender-mcp` / `v0.1.0` / `IfNotPresent` | Server image. |
| `resources` | requests `100m`/`128Mi`, limits `1`/`512Mi` | MCP server sizing (lightweight; the sidecar does the work). |
| `service.type` / `port` / `targetPort` | `ClusterIP` / `9104` / `9104` | Service `blender-mcp-service`; only 9104 is exposed — never 9876. |
| `securityContext` | non-root uid/gid 10001, `fsGroup: 10001`, `RuntimeDefault` seccomp | Pod-level hardening + PVC writability. Keep. |
| `containerSecurityContext` | `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, drop `ALL` | Applied to **both** containers. Keep. |
| `imagePullSecrets` | `[]` | Only for private GHCR packages. |
| `nodeSelector` / `tolerations` / `affinity` / `podAnnotations` | `{}` / `[]` / `{}` / `{}` | Standard placement knobs, rendered only when non-empty. |

**Persistence / audit:**

| Key | Default | Meaning |
|---|---|---|
| `persistence.*` | enabled, 10Gi, RWO, `/data` | See §2.3. |
| `audit.enabled` | `true` | Hash-chained audit trail at `<mountPath>/.audit.jsonl` (`scene_save`, `scene_open`, `scene_reset`, `code_exec` — refusals included, with a `reason`). `false` renders `BLENDER_MCP_AUDIT_ENABLED="false"` explicitly (the server default is true) and no audit-file env. |

**Exposure / metrics / platform:**

| Key | Default | Meaning |
|---|---|---|
| `ezua.*` | enabled, VS on, endpoint set, 660s, authz off | See §2.4. |
| `extraAllowedHosts` | `[]` | See §2.4. |
| `metrics.enabled` / `serviceMonitor` / `interval` | `false` / `true` / `30s` | `/metrics` (`blender_mcp_tool_requests_total{tool,outcome}`) + ServiceMonitor. Default off = no route, no CR. |
| `kyverno.enabled` | `false` | Vendor-label ClusterPolicy hook. |
| `networkPolicy.*` | `enabled: false` | Ingress allowlist; see §7. |
| `podDisruptionBudget.enabled` / `.minAvailable` | `false` / `1` | See §2.5. |

**Render links via S3 (optional, off by default — §12):**

| Key | Default | Meaning |
|---|---|---|
| `renderStorage.enabled` | `false` | `true` = `look` uploads each render to S3 and returns a presigned GET link instead of inline base64; `false` renders no S3 env (old behaviour, byte-identical default pod). |
| `renderStorage.endpoint` | `""` | In-cluster S3 API the server uploads to (`http://`/`https://`); required when enabled. |
| `renderStorage.publicEndpoint` | `""` | Browser-reachable host presigned links are signed for; `""` = `endpoint`; may be emptied. |
| `renderStorage.bucket` | `""` | Existing bucket; required when enabled (the chart never creates it). |
| `renderStorage.prefix` | `renders/` | Key prefix in the bucket; blank = server default `renders/`. |
| `renderStorage.linkTtlSeconds` | `3600` | Presigned link lifetime; the server clamps it to 60..604800. |
| `renderStorage.existingSecret` | `""` | Operator-created Secret carrying the S3 key pair; required when enabled. |
| `renderStorage.existingSecretKeyAccess` / `.existingSecretKeySecret` | `accessKey` / `secretKey` | Key names inside that Secret. |

### 3.3 Underlying detail: values → environment variables

`templates/deployment.yaml` renders these (you normally never touch them
directly):

| Env var | Container | Rendered from |
|---|---|---|
| `BLENDER_HOST` / `BLENDER_PORT` | server | fixed `127.0.0.1` / `9876` (the sidecar's loopback listener) |
| `BLENDER_MCP_DATA_DIR` | server | `persistence.mountPath` |
| `BLENDER_MCP_ALLOW_CODE_EXEC` | server | `tools.allowCodeExec` (`"true"`/`"false"`) |
| `BLENDER_MCP_SAFE_MODE` | server | `tools.safeMode` (`"true"`/`"false"`) |
| `BLENDER_MCP_MAX_CODE_BYTES` | server | `tools.maxCodeBytes` |
| `BLENDER_MCP_TIMEOUT_SECONDS` | server | `blender.timeoutSeconds` |
| `BLENDER_MCP_AUDIT_ENABLED` | server | `audit.enabled` (always rendered) |
| `BLENDER_MCP_AUDIT_FILE` | server | `<mountPath>/.audit.jsonl` (only when `audit.enabled`) |
| `BLENDER_MCP_METRICS_ENABLED` | server | `"true"` only when `metrics.enabled` |
| `BLENDER_MCP_S3_ENDPOINT` | server | `renderStorage.endpoint` (only when `renderStorage.enabled`) |
| `BLENDER_MCP_S3_PUBLIC_ENDPOINT` | server | `renderStorage.publicEndpoint` (may be `""`; the server then signs for the endpoint) |
| `BLENDER_MCP_S3_BUCKET` | server | `renderStorage.bucket` |
| `BLENDER_MCP_S3_PREFIX` | server | `renderStorage.prefix` (may be `""`; server default `renders/`) |
| `BLENDER_MCP_S3_LINK_TTL_SECONDS` | server | `renderStorage.linkTtlSeconds` (rendered as a quoted string; may be `""`; server default 3600) |
| `BLENDER_MCP_S3_ACCESS_KEY` | server | `renderStorage.existingSecret` / `existingSecretKeyAccess` via `secretKeyRef` (no `optional`) |
| `BLENDER_MCP_S3_SECRET_KEY` | server | `renderStorage.existingSecret` / `existingSecretKeySecret` via `secretKeyRef` (no `optional`) |
| `BLENDER_MCP_API_KEYS` | server | `apiKey.existingSecret` / `existingSecretKey` via `secretKeyRef` (no `optional`) |
| `BLENDER_MCP_API_KEYS_FILE` | server | `/etc/mcp-keys/<existingSecretKey>` (mounted read-only Secret, `optional: true`) |
| `MCP_HOSTNAME` | server | `ezua.virtualService.endpoint` (when `ezua.enabled` + endpoint) |
| `MCP_EXTRA_ALLOWED_HOSTS` | server | `blender-mcp-service.<ns>.svc.cluster.local:*` first, then `extraAllowedHosts` (when transport security is active) |
| `HOME` | server | `/tmp` (emptyDir; read-only rootfs scratch) |
| `HOME` / `TMPDIR` | sidecar | `/home/blender` (emptyDir) / `/tmp` (emptyDir) |
| `BLENDER_USER_SCRIPTS` | sidecar | `/opt/blender-user` (the baked-in upstream add-on) |
| `BLENDERMCP_NO_UPDATE_CHECK` | sidecar | `1` (no PyPI update check; pinned image) |

`BLENDER_MCP_LOG_LEVEL` defaults to `INFO` and is read at startup in `main()`
to configure Python logging (`_configure_logging()`; unknown names fall back to
`INFO`). The chart does **not** render it — there is no values knob in v0.1.0;
set it via a pod env override (or a chart change) if you need debug logs. Same
for `MCP_API_KEYS`: accepted as a union alias but not rendered — the chart uses
`BLENDER_MCP_API_KEYS`.

All seven `BLENDER_MCP_S3_*` env vars render **only when
`renderStorage.enabled: true`**, and only on the `blender-mcp` server container
(the sidecar env never changes). With the default (`false`) the server env list
is byte-identical to a chart without render storage.

### 3.4 Chart contents (what the render produces)

Default render (optional features off): `Deployment` (two containers, one pod),
`Service` (`blender-mcp-service`, port 9104), `VirtualService`,
`PersistentVolumeClaim` (`blender-mcp-data`). Additive, off by default:
`NetworkPolicy`, `PodDisruptionBudget`, `ServiceMonitor` (with metrics),
`AuthorizationPolicy` (oauth2-proxy), `Kyverno ClusterPolicy`. `NOTES.txt`
carries the Secret bootstrap command, endpoints, client JSON, and posture
warnings. `renderStorage.enabled: true` adds **no Kubernetes object** — only
the seven `BLENDER_MCP_S3_*` env vars on the server container; the bucket and
the credential Secret are operator-created (§12).

## 4. Import and install (PCAI steps)

1. **Build and push both images** (§2.2) on a Docker host.
2. **Pre-create the API-key Secret** (§2.1) in the release namespace —
   `kubectl create namespace <namespace>` first if it does not exist yet
   (PCAI's namespace creation tolerates an existing namespace). If you will
   enable render links, also create the bucket and the `blender-mcp-s3`
   Secret first (§12).
3. **Import the packaged chart once** into PCAI (AI Essentials / EzAppConfig
   import) — `blender-mcp-0.1.0.tar.gz`, produced by `helm-p` /
   `automation.sh`; never hand-build the archive.
4. **Create the deployment from the catalog entry**; PCAI creates the
   namespace (if it did not exist) and opens the chart's Helm Values editor.
5. **Paste a full values document** — `helm/values-examples/values.g2.yaml`
   or `values.hosted-trial.yaml` (full documents; the editor replaces the
   chart's bundled values). Adjust the placeholders/lines the file calls out
   (e.g. `<cluster-domain>`, the API-key Secret name), keep `${DOMAIN_NAME}`
   as-is, and set `apiKey.existingSecret` to the Secret you created. To enable
   render links, set the `renderStorage` block (bucket and Secret in place —
   §12); the shipped examples leave it off.
6. **Apply.** PCAI renders and installs; the PVC binds; the server and sidecar
   containers start. The sidecar may take a while on first boot (Blender under
   software GL; startup probe tolerates 300s).
7. **Verify** per [VERIFICATION.md](VERIFICATION.md): both containers Ready,
   `/healthz` 200, unkeyed `/mcp` 401 and keyed `/mcp` 200, `get_addon_status`
   connected, one `look` (a presigned link when render storage is on; an inline
   image with `base64=true`), one save/list cycle, one audit entry.

## 5. Upgrade / rollback / uninstall

### 5.1 Upgrade

1. Import the newer chart package into PCAI (or update the chart source for
   operator installs).
2. Re-apply the values document — the site-specific values carry over
   unchanged (maps merge recursively; lists replace).
3. Image tags flow from the chart; a new chart version rolls the Deployment
   with the new tag. **Confirm both tags moved:** `image.tag` (server) and
   `blender.image.tag` (sidecar) are separate keys in `values.yaml`; after a
   version bump verify `blender.image.tag` matches the `-blender` image you
   pushed (VERIFICATION.md §1 shows the running-image check). At 0.1.0 both are
   `v0.1.0`; the current shared `bump_version.sh` bumps only the top-level
   `image.tag` (a release-tooling gap flagged for the next release — do not
   assume the sidecar tag moved).
4. **Saved scenes, renders, and the audit trail live on the PVC and survive
   restarts and upgrades.** The in-memory Blender scene does **not**: after a
   rollout, call `open_scene` to reload a saved `.blend` (or `list_scenes` to
   see what is there). Note that `xvfb-run` does not forward SIGTERM to Blender:
   on pod termination the container ends at kubelet's grace period (SIGKILL),
   so only what was already written to `/data` survives.
5. **Render-links upgrade (new server image + values + tool pins).** Render
   links ship in a new server image and chart version; the `v0.1.1` server
   image predates them and ignores `BLENDER_MCP_S3_*`. Roll out the new server
   image first (the sidecar image is unchanged), make sure the re-applied values
   document carries the `renderStorage` block (PCAI replaces the chart's
   bundled values; a document that omits the block now resolves to disabled
   rather than failing the render, so an old pasted document silently keeps
   inline `look`), then **re-approve the changed tool-definition pins for
   `look` and `get_addon_status` in the gateway**: with `toolPinMode: block` a
   changed description/inputSchema is withheld until an operator clears the pin
   in the gateway's **Tool-definition pins** card. By contrast, the
   `tools.allowCodeExec` env flip changes no tool definition and needs no
   re-approval. Full steps and the RE-PIN note: §12.

### 5.2 Rollback / uninstall

- **Rollback:** re-import the previous chart version and re-apply the same
  values (the values document is the state). The PVC is untouched.
- **Uninstall (PCAI-way):** delete the deployment from the PCAI UI. The PVC and
  the operator-created Secret **survive** until explicitly deleted — that
  persistence is intentional. Delete the PVC only when you mean to destroy the
  saved scenes, renders, and audit trail:

  ```fish
  kubectl -n blender-mcp delete pvc blender-mcp-data
  kubectl -n blender-mcp delete secret blender-mcp-apikey
  ```

### 5.3 Persistence and backup

- The PVC holds everything worth keeping: `scenes/*.blend` and the audit trail
  `/.audit.jsonl`. `renders/` and `.tmp/` are disposable outputs.
- Back it up with your storage's snapshot/clone mechanism (e.g. a VAST
  snapshot of `gl4f-filesystem`) or by copying from a helper pod that mounts
  the same claim: `scenes/` and `.audit.jsonl` are the two directories/files
  that matter. The audit trail is append-only JSONL; copy it whole so the hash
  chain stays verifiable.
- To keep the audit trail off a volume that a code-exec caller can write to,
  ship `.audit.jsonl` to an append-only sink regularly (see §8 caveat).
- Changes to `persistence.*` on an existing release cannot shrink a PVC; to
  resize, use your storage class's expansion path or an `existingClaim`.

## 6. GPU (optional, off by default)

**Default posture: CPU-only.** `blender.gpu: 0` renders no `nvidia.com/gpu`
resource. The shipped sidecar image is CPU-only (see `blender/Dockerfile`:
Blender + Xvfb + Mesa software GL); `look(mode="camera")` is a **Cycles CPU** render and
`look(mode="viewport")` uses the add-on's offscreen viewport capture under
software GL. This is the reliable headless path and fits the cluster's CPU
headroom comfortably.

What the cluster actually looks like (checked 2026-12-15): two worker nodes,
each 8× NVIDIA H200 NVL (16 GPUs, MIG disabled); 14/16 already requested by LLM
serving; a new GPU pod may hit a **licence admission gate** (`ValidatingLicense`
— the pending `unsloth-studio` pod showed it) and likely needs the right
`priorityClassName` plus platform approval. Treat GPUs as a scarce shared
resource, not baseline capacity.

If you still need a GPU:

1. **Build a CUDA-enabled sidecar image.** The default `blender/` image carries
   no CUDA userspace/NVIDIA container runtime integration, the chart mounts no
   GPU device/EGL support, and the entrypoint forces software GL
   (`LIBGL_ALWAYS_SOFTWARE=1`, `GALLIUM_DRIVER=llvmpipe`, Mesa llvmpipe);
   requesting a GPU with it gives the pod a device it cannot use. Base a custom
   image on a CUDA runtime image (or install the CUDA runtime + driver-compatible
   libraries), remove those software-GL overrides, bake Blender + Xvfb + the
   add-on the same way, and push it under a new tag.
2. **Set the values:** `blender.image.repository` / `.tag` to your image,
   `blender.gpu: 1` (adds `nvidia.com/gpu: 1` under the sidecar's limits only),
   and `nodeSelector`/`tolerations` for the GPU nodes
   (`nvidia.com/gpu.present: "true"` matches the worker labels; see
   `kubectl get nodes --show-labels`).
3. **Priority / licence:** the chart has **no** `priorityClassName` key. If the
   cluster's licence gate requires `vendor-gpu` / `mlis-gpu` at creation, the
   chart must be extended (or the pod created by a wrapper) before the GPU
   request schedules — confirm with the platform owner first.
4. **Remember the tool surface:** `look(mode="camera")` remains Cycles CPU;
   the GPU currently affects the sidecar's general Blender/GL capacity, not
   which renderer the tools use. Validate what you actually gain before
   committing a scarce GPU.

## 7. Enabling code execution (`tools.allowCodeExec` + `tools.safeMode`)

`execute_blender_code` is the one tool that turns a caller with the API key
into **arbitrary Python inside the Blender sidecar container**. It is gated by
two independent knobs and off by default:

| `tools.allowCodeExec` | `tools.safeMode` | Behavior |
|---|---|---|
| `false` (default) | any | Tool is registered but **refuses** with `Error: execute_blender_code is disabled. Arbitrary Python execution in the Blender sidecar is off by default; the operator must set BLENDER_MCP_ALLOW_CODE_EXEC=true (chart: tools.allowCodeExec=true) after reviewing the threat model. Safe mode (BLENDER_MCP_SAFE_MODE) still applies to scripts unless explicitly disabled.` No socket call, no code run; the attempt is audited (`code_exec`, `ok: false`, `reason: "disabled"`). All other tools work. |
| `true` | `true` (default) | `code_guard.py` AST-validates each snippet before it reaches Blender. Blocked imports/builtins/dunder/dangerous `bpy` paths are rejected with `Rejected by safe mode - line N: <reason>` (e.g. `Rejected by safe mode - line 1: import of module 'os' is not allowed under safe mode`); the code never reaches the socket, and the rejection is audited (`reason: "safe_mode"`). Allowed `bpy` modelling/render/save/import-export code runs. |
| `true` | `false` | **Unrestricted Python in the sidecar** (any import, any file/network access the container has). Only for a trusted single-tenant deployment where the caller is as trusted as the operator. |

Enable the safe form:

```yaml
tools:
  allowCodeExec: true
  safeMode: true        # keep the AST guard
  maxCodeBytes: 65536
```

Apply → the Deployment rolls (the server re-reads the process env per call, but
in a pod that env only changes when a new pod starts). `get_addon_status` then
reports `code_exec_enabled: true, safe_mode: true`. To go unrestricted, set
`safeMode: false` deliberately and re-apply.

**Through the PCAI gateway:** the gateway's MCP argument policy refuses any
EXEC-class argument (`code`, `command`, …) longer than 64 tokens with
`arguments-too-complex` before the request reaches blender-mcp. To run full bpy
build scripts in one `execute_blender_code` call, add
`blender-mcp.execute_blender_code` to `settings.mcp.argPolicy.exempt` in
`PCAI_LLM/helm/local/values.g2.yaml` (env `PCAI_LLM_MCP_ARG_POLICY_EXEMPT`,
comma-separated; keep `aegis.submit_scan`). The SE-G2 site values exempt it as
of 2026-12-18. The gateway's URL/IP token scan is not the control for this
tool: `tools.allowCodeExec`, safe mode, and the pod boundary above are.

### Threat model — read before enabling

- **What the caller gets:** arbitrary Python in the `blender` container, as
  uid 10001, with the `/data` PVC writable, `/tmp` and `/home/blender`
  writable, the pod network reachable (the chart's NetworkPolicy is
  ingress-only, so egress is whatever the cluster allows), and CPU/time bounded
  only by the sidecar's resource limits and `blender.timeoutSeconds` (180s per
  command) / `maxCodeBytes`. That is shell-equivalent access to this pod.
- **What it does not get (by container design):** no Kubernetes API token
  (`automountServiceAccountToken: false`; the sidecar's env carries no API key
  and no Secret mount), no root, no write access to the root filesystem, no
  other containers' secrets. The API key lives in the **server** container
  only; the sidecar cannot read it.
- **The audit trail is best-effort and on the same PVC.** `code_exec` entries
  record the code's SHA-256 and size, the safe-mode flag, outcome and a fixed
  `reason` on failure — never the code. Refused and rejected attempts are
  audited too (`ok: false`, `outcome: "error"`, `reason: "disabled"` /
  `"safe_mode"` / `"too_large"`), so the trail shows attempt volume as well as
  executed scripts. A caller with code execution can also read or rewrite `/data/.audit.jsonl`
  (it mounts the same volume as uid 10001). The hash chain catches edits by
  outsiders and accidental corruption; it is not tamper-proof against the
  key holder. If you need stronger evidence, ship the trail to an append-only
  sink and restrict who holds the key.
- **Safe mode is a prompt-injection guard, not a sandbox.** It blocks `os`/`sys`/
  `subprocess`/`socket` imports, dunder escapes, `eval`/`exec`/`open`, and
  persistence/auto-run `bpy` paths — but it deliberately allows `bpy`
  file/render/import-export operators (a render writes a file; `images.load`
  reads one; `save_as_mainfile` can write outside `/data` if given a path).
  Allowed operators may still touch URLs or the filesystem in ways the AST does
  not audit. Don't treat `safeMode: true` as isolation.
- **One shared scene, one call at a time.** A script can hang or crash Blender
  (the socket timeout aborts the wait, not necessarily the script); the sidecar
  restarts and unsaved scene state is lost. It can also fill the PVC.
- **Safe mode does not apply to the server's own trusted scripts.**
  `get_scene_info`, `look(mode="camera")`, `save_scene`, `open_scene`, and
  `reset_scene` use the add-on's `execute_code` command internally with
  server-authored code; that is why they work with `allowCodeExec: false`.
- **Recommended posture:** keep `allowCodeExec: false` unless scripted modelling
  is the point; if enabled, keep `safeMode: true`, give the deployment its own
  namespace/release and a narrow key, and consider a cluster egress policy for
  that namespace. This is the same deliberate opt-in as applygate writes and
  k8s-mcp exec.

## 8. Audit verification

With `audit.enabled: true` (default) the server appends one JSON object per
line to `<persistence.mountPath>/.audit.jsonl` (`/data/.audit.jsonl`),
hash-chained (`prev_sha256` on every line) and attributed with the matched
key's fingerprint and the ASGI client (`caller: {key_fp, client}` — never the
key). Events: `scene_save`, `scene_open`, `scene_reset`, `code_exec` — **all
four record refusals as well as successes** (`ok: false` plus a fixed-vocabulary
`reason`). `code_exec` carries `{code_sha256, code_bytes, safe_mode, outcome}`
plus `reason` on failure (`disabled` | `too_large` | `safe_mode` | `addon_error`
| `transport_error` | `internal_error`); the raw code and the safe-mode
violation text are never written. Each entry also has `ts`
(`YYYY-MM-DDTHH:MM:SSZ`) and `prev_sha256`. The exact per-event field table is
in [FEATURES.md § Audit trail](FEATURES.md#audit-trail).

Inspect the tail:

```fish
kubectl -n blender-mcp exec deploy/blender-mcp -c blender-mcp -- tail -n 5 /data/.audit.jsonl
```

Verify the chain in the pod (the server image carries `mcp_fleet_common`, and
`python` on PATH):

```fish
kubectl -n blender-mcp exec deploy/blender-mcp -c blender-mcp -- python -c 'import json; from mcp_fleet_common.audit import verify_audit_chain; print(json.dumps(verify_audit_chain("/data/.audit.jsonl")))'
```

Expected: `{"file": "/data/.audit.jsonl", "exists": true, "entries": N,
"legacy_entries": 0, "ok": true, "first_bad_line": null, "error": ""}`.
`ok: false` names the first offending line — a modified, truncated, reordered,
or blank line breaks the chain from there. Preserve the file before
investigating.

Notes: the trail is best-effort (a write failure warns on stderr and never
blocks the tool call); `audit.enabled: false` disables writes; the sidecar can
write the same volume (see §7); and the audit file is not on pod logs, so
`kubectl logs` will not show it — read the file or copy it out.

## 9. Network zone

`networkPolicy.enabled: false` by default. When enabled, the chart renders an
**ingress-only** NetworkPolicy on TCP 9104 (`templates/networkpolicy.yaml`)
admitting:

- pods in the same namespace (`networkPolicy.sameNamespace: true`);
- namespaces listed in `networkPolicy.authorizedClients.namespaces`;
- the edge gateway pods (`networkPolicy.ingressGatewayNamespace`,
  `istio-system`; labels `app: istio-ingressgateway`) while
  `allowEzafGatewayIngress: true`;
- node-originated kubelet probes from `networkPolicy.probeCidrs` (minus
  `probeExceptCidrs`). Include the node IPs `/32`s — without them readiness/
  liveness probes from the kubelet fail and the pod never becomes Ready. A
  `0.0.0.0/0` probe CIDR with empty `probeExceptCidrs` is refused by the
  template.

Egress is intentionally unrestricted by this policy (the default Blender pod
needs no egress). If you enable `tools.allowCodeExec` and want egress closed,
add a separate egress policy/namespace control.

Operational notes:

- **Metrics scraping:** with `metrics.enabled: true`, add the Prometheus scrape
  namespaces (e.g. `prometheus`, `monitoring` — whatever your stack uses) to
  `authorizedClients.namespaces`, or scrapes time out silently.
- **Gateway:** keep `allowEzafGatewayIngress: true`; external clients ride the
  SSO/config-gated edge.
- **Never open 9876:** there is no Service or containerPort for the add-on; the
  network zone governs only 9104.
- **The hardened G2 overlay** (`helm/values-examples/values-hardened-g2.yaml`)
turns this on with the fleet caller list, gateway ingress, placeholder
`probeCidrs`, `extraAllowedHosts`, `kyverno.enabled: true`, and the gateway
path; it is an OVERLAY merged onto the base G2 document, not a standalone file.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Pod `CreateContainerConfigError` from first schedule | The API-key Secret (`apiKey.existingSecret`, default `blender-mcp-apikey`) does not exist in the release namespace — or, with render links enabled, `renderStorage.existingSecret` (`blender-mcp-s3`) is missing | Create it (§2.1; S3 Secret extraction in §12); the chart never creates either; the pod recovers on kubelet retry |
| `/mcp` answers 401 for a key that should work | Secret key mismatch or stale key: the mounted **file** (`/etc/mcp-keys/api-keys`) is authoritative and wins over the env snapshot; an empty file/Secret is authoritative-empty (401 for all) | `kubectl -n <ns> get secret <name> -o jsonpath='{.data.api-keys}' | base64 -d`; fix the Secret and retry (file re-reads per request); check the header is `X-API-Key: <key>` or `Authorization: Bearer <key>` |
| `/mcp` answers **421 Misdirected Request** | DNS-rebinding Host pin: request Host is not `MCP_HOSTNAME` (gateway path) or not in `MCP_EXTRA_ALLOWED_HOSTS` (in-cluster path) | Use the configured endpoint via the gateway; for in-cluster Service-DNS calls confirm the chart rendered the service DNS in `MCP_EXTRA_ALLOWED_HOSTS` (it does when ezua is on); with `ezua.enabled: false`, add the service DNS to `extraAllowedHosts`. Changing the endpoint needs a rollout |
| Gateway **503** / `no healthy upstream`, or `/mcp` 503 while the pod looks up | Pod is not Ready: readiness requires **both** containers Ready, and the sidecar is Ready only when `127.0.0.1:9876` is listening; the MCP server probes `/healthz` | `kubectl -n <ns> get pods`; `kubectl describe pod`; `kubectl logs ... -c blender`; `kubectl logs ... -c blender-mcp`; see the sidecar rows below |
| Sidecar probes never ready / `startupProbe` fails after 300s | Xvfb failed to start, `/tmp/.X11-unix` not writable, Blender crashed on missing GL/X libs, add-on import/autostart failed, non-loopback add-on preferences, env `BLENDER_USER_SCRIPTS`/`HOME` mismatch, **or the container is "running" with zero sidecar logs while `ps` shows `xvfb-run` + `Xvfb` but no `blender` child** — `xvfb-run` ran as PID 1: Xvfb skips its SIGUSR1-to-parent readiness signal when its parent is PID 1, so `xvfb-run`'s `wait` never returns and Blender is never launched (an image built before the entrypoint's child+`wait` fix; see [`../blender/README.md`](../blender/README.md) "xvfb-run must not be PID 1"). The sidecar's own probe gives up at ~90s and exits non-zero, so a Blender/add-on failure often appears as CrashLoopBackOff with a `[blender-mcp-start] FATAL: ...` line rather than a pod sitting unready for the full 300s; the PID-1 hang is the silent exception (no logs at all) | `kubectl logs deploy/blender-mcp -c blender --tail=200` and look for the `[blender-mcp-start]` sequence (`Blender 4.5.18 starting under Xvfb` → `enabled add-on module 'blender_mcp'` → `addon socket accepted a connection on 127.0.0.1:9876`); `ps -eo pid,ppid,stat,args -c blender` — a healthy sidecar has a `blender --python /opt/blender/start_addon.py` child, only `xvfb-run`+`Xvfb` is the PID-1 class (run the current sidecar image: entrypoint keeps `xvfb-run` a child and passes `-e /dev/stderr`); inside the pod `ss -ltn | grep ':9876 '`; confirm `HOME=/home/blender` and `/tmp` are writable emptydirs (the entrypoint creates `/tmp/.X11-unix`, `/data/.tmp`, `/data/scenes`, `/data/renders`). |
| `look(mode="viewport")` fails, returns black/blank, or a GL/`GPUOffScreen` error | Headless software GL under Xvfb cannot produce a viewport capture on this node/image | Use `look(mode="camera")` — a Cycles CPU render through the active camera, written to `/data/renders/`; the tool's viewport error message says so. Camera mode needs a scene camera; add one via `execute_blender_code` (when enabled) or open a scene that has one |
| `look(mode="camera")` times out / `Error: … timed out` | Render exceeded `blender.timeoutSeconds` (180s default); single in-flight command holds the lock for the whole render | Lower `max_size` / `samples` in the call; raise `blender.timeoutSeconds` (keep below the 660s VS timeout) and/or raise `ezua.virtualService.timeout`; raise `blender.resources` |
| `look` returns a text caption only (no image) ending `...render links are not configured; pass base64=true...` | `base64=false` is the default and S3 render storage is off (the chart default) | Call `look(base64=true)` for the inline image, or enable render links (§12) |
| `look` caption says `Render link unavailable: ...` | S3 render storage is partial/misconfigured or the upload/presign failed: bucket missing, bad credentials, unreachable/wrong endpoint, or the identity lacks `Write:<bucket>` | The detail names the bucket/key or the missing env var. Check `renderStorage.*`, that `blender-mcp-s3` carries the right keys, and that the bucket exists; `look(base64=true)` still returns the PNG and the file is on the PVC. `get_addon_status.s3_configured` is `false` for partial/malformed config |
| `get_addon_status` reports `s3_configured: false` although `renderStorage.enabled: true` | Partial/malformed S3 config (one of endpoint/bucket/keys empty, or the endpoint lacks `http://`/`https://`), or the pod still runs an image that predates render links (`v0.1.1` ignores `BLENDER_MCP_S3_*`) | Check the `blender-mcp` container env (`kubectl -n <ns> get deploy blender-mcp -o yaml`), the endpoint scheme and the running image tag; the first `look` caption reports the specific config problem |
| Presigned render link returns 403 / `SignatureDoesNotMatch` / `Request has expired` | Link outlived `linkTtlSeconds`; the URL host is not the host it was signed for (`publicEndpoint` vs the in-cluster `endpoint`); or the S3 identity lacks read on the bucket | Re-run `look` for a fresh link; set `publicEndpoint` to the browser-reachable SeaweedFS host (links signed for the in-cluster host fail on the public host); confirm the identity can read `blender-renders`; raise `linkTtlSeconds` (max 604800) if needed |
| `helm template` fails: `renderStorage.<key> is required when renderStorage.enabled is true` | `renderStorage.enabled: true` with `endpoint`, `bucket` or `existingSecret` empty | Set the missing value; `publicEndpoint`, `prefix` and `linkTtlSeconds` may stay empty (§12) |
| `look` / `get_addon_status` missing from the gateway's offered tools after the rollout | Their tool-definition pins changed and `toolPinMode: block` withholds them until re-approved | Re-approve `look` and `get_addon_status` in the gateway's Tool-definition pins card (§12) |
| Gateway **504** on a long call | Request outlived `ezua.virtualService.timeout` (660s) | Keep calls under the VS timeout; raise `ezua.virtualService.timeout` for long renders, or make renders smaller |
| PVC `Pending` | No StorageClass / wrong `storageClassName` / access mode unsupported | `kubectl -n <ns> describe pvc blender-mcp-data`; pin `storageClassName` (e.g. `gl4f-filesystem`); use `ReadWriteOnce` for single-replica classes; or provide `persistence.existingClaim` |
| Pod starts but every write fails `EACCES` / `list_scenes` empty / audit missing | PVC not group-writable by uid 10001 (`fsGroup` removed or existing claim owned by another uid) | Keep `securityContext.fsGroup: 10001`; check the claim's mode; test with the `touch /data/.wtest` exec (§2.3); for an existingClaim, chown/group it for 10001 or recreate |
| `list_scenes` empty after a restart, or scenes vanish | `persistence.enabled: false` (emptyDir), wrong `mountPath`, or a different PVC/existingClaim than before | Enable persistence and confirm the claim/mount; scenes live under `<mountPath>/scenes/` |
| Blender sidecar CrashLoopBackOff / OOMKilled / restarting | A `[blender-mcp-start] FATAL` startup failure (add-on did not enable / socket never listened in ~90s / non-loopback prefs); large scene or render exceeded `blender.resources` (default limit 8Gi); a code-exec script crashed Blender; GL/Xvfb instability | `kubectl describe pod` for `OOMKilled`/reason; `kubectl logs -c blender` for the `FATAL` line or the last Blender traceback; raise `blender.resources.limits.memory`; after a crash, `open_scene` to reload the last saved `.blend` (unsaved scene is lost). Note `xvfb-run` does not forward SIGTERM: termination ends at the grace period; only `/data` survives. |
| `ImagePullBackOff` / `ErrImagePull` | One of the two images is not pushed, tag wrong, or the GHCR package is private without `imagePullSecrets` | Confirm both images exist and tags match `Chart.yaml`/values; add `imagePullSecrets` for private packages; check `kubectl describe pod` events. The first pull of the (large) Blender sidecar takes time — startup probe allows 300s |
| `execute_blender_code` returns `Error: execute_blender_code is disabled. …` | `tools.allowCodeExec` is false (the default) | Working as designed; the refusal is audited (`reason: "disabled"`). Enable per §7 only if this deployment should run scripted modelling |
| `execute_blender_code` returns `Error: code is too large (N bytes; maximum is M bytes).` | The snippet exceeds `tools.maxCodeBytes` (65536) | Send a smaller snippet; raise `tools.maxCodeBytes` only if you mean to accept larger scripts. Audited (`reason: "too_large"`) |
| `execute_blender_code` returns `Rejected by safe mode - line N: <reason>` (e.g. `import of module 'os' is not allowed under safe mode`) | `code_guard.py` AST allowlist blocked an import/builtin/dunder/`bpy` path (`import os`, `open(...)`, `__class__`, `bpy.app.handlers`, `bpy.ops.text.*`, …) | Rewrite with allowlisted modules (`bpy`, `bmesh`, `mathutils`, …); review the safe-mode table in FEATURES.md. Audited (`reason: "safe_mode"`, no violation text). Do not disable safe mode just to make one snippet pass unless you accept unrestricted Python (§7) |
| `get_addon_status` reports `connected: false` | Sidecar not up yet, add-on socket died, or `BLENDER_HOST`/`BLENDER_PORT` wrong (chart fixes these at `127.0.0.1:9876`) | Check sidecar readiness/logs; `ss -ltn` in `-c blender`; restart the pod if the add-on listener is gone |
| `save_scene` / `open_scene` / `reset_scene` asks for confirmation or fails | `open_scene`/`reset_scene` require `confirm=true` (missing → `Error: confirm=true is required to open/reset …`); `save_scene` refuses an existing name unless `overwrite=true` (`Error: scene '<name>' already exists at <path>; pass overwrite=true to replace it.`); `open_scene` needs the file under `scenes/` (`Error: scene '<name>' not found in <scenes_dir> (use list_scenes …)`); invalid names → `Error: invalid scene name: name must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ …` | Pass `confirm=true` / `overwrite=true`; `list_scenes` first; names match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`. Refusals are audited with a `reason` |
| `verify_audit_chain` reports `ok: false` at line N | The trail was modified/truncated/reordered, or a concurrent writer from another mount (not expected with one replica) forked the chain | Preserve a copy of `/data/.audit.jsonl`; inspect line N; check who has the PVC mounted; restore from backup if needed |
| `GET /` returns 404 | Expected: there is no web UI. Routes: `/mcp`, `/messages/` (legacy SSE message POST), `/health`, `/healthz`, optional `/metrics` | Use `/mcp` |
| Duplicate virtual hosts / traffic split | Two releases share the same `ezua.virtualService.endpoint` | Make the endpoint unique per release |

## 11. Deployment profiles

Sanitized, secret-free examples in [`../helm/values-examples/`](../helm/values-examples/README.md);
real per-site values live in `helm/local/` (gitignored). Paste a full document
for G2 or hosted trial; `values-hardened-g2.yaml` is an **overlay** merged onto
the G2 document.

| Posture key | G2 lab (`values.g2.yaml`) | Hosted trial (`values.hosted-trial.yaml`) |
|---|---|---|
| `${DOMAIN_NAME}` | Literal cluster domain (paste-ready) | Placeholders kept — PCAI resolves them |
| API key Secret | `mcp-fleet-apikeys` / `api-keys` | `mcp-fleet-apikeys` / `api-keys` (or the customer's own) |
| Persistence | `gl4f-filesystem`, `ReadWriteMany`, 10Gi | Default StorageClass, `ReadWriteOnce`, 10Gi |
| Kyverno | `enabled: true` | `enabled: false` |
| Metrics | `enabled: true` (+ ServiceMonitor) | `enabled: false` (set true if the stack has the CRD) |
| Code execution | `allowCodeExec: false`, `safeMode: true` | same |
| Render links (S3) | tracked example: off; site file `helm/local/values.g2.yaml`: on (SeaweedFS `blender-renders`, Secret `blender-mcp-s3`) | off |
| GPU | `blender.gpu: 0` | `0` |
| Gateway auth | `authorizationPolicy.enabled: false` | same (decide per trial) |
| NetworkPolicy | base: off; **hardened overlay**: on with caller list | base: off |

## 12. Render links via S3 (optional)

With `base64=true`, `look` returns the PNG inline as an image content block (one
image plus a caption). With **render storage** enabled, the default
`base64=false` still saves the PNG on the `/data` PVC **and** uploads it to an
S3-compatible bucket; the result is one text block — the caption plus a
time-limited **presigned GET link** — so a render no longer sends ~100k+
characters of base64 through the gateway relay. When render storage is off,
the default `base64=false` returns the caption only and says to pass
`base64=true` for the image. Tools, audit and the sidecar are unaffected; the
sidecar never talks to S3.

The chart default is `renderStorage.enabled: false` and renders **no**
`BLENDER_MCP_S3_*` env, so the default pod is byte-identical to before.

### 12.1 Prerequisites — bucket + Secret (operator-created)

The chart creates neither the bucket nor the credential Secret.

**1. The bucket** (`blender-renders` in the site file; any pre-existing bucket
works — set `renderStorage.bucket`). On the fleet SeaweedFS, create it once
(idempotent) with the admin S3 credentials, from the workspace root
(`SeaweedFS/s3_helper.py`; see `SeaweedFS/documentation/CLIENTS.md`):

```fish
# Admin S3 creds for SeaweedFS. From a laptop use the public host; from a pod
# the in-cluster endpoint http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333.
# The identity Secret is seaweedfs-s3-identity in the shipped profiles (or
# <fullname>-s3-config for a chart-managed SeaweedFS).
set -gx S3_ENDPOINT "https://seaweedfs-s3.<cluster-domain>"
set -gx S3_ACCESS_KEY (kubectl -n seaweedfs get secret seaweedfs-s3-identity \
    -o jsonpath='{.data.seaweedfs_s3_config}' | base64 -d \
    | jq -r '.identities[0].credentials[0].accessKey')
set -gx S3_SECRET_KEY (kubectl -n seaweedfs get secret seaweedfs-s3-identity \
    -o jsonpath='{.data.seaweedfs_s3_config}' | base64 -d \
    | jq -r '.identities[0].credentials[0].secretKey')
python3 SeaweedFS/s3_helper.py mkdir blender-renders   # idempotent; exists -> no-op
python3 SeaweedFS/s3_helper.py buckets                  # expect blender-renders listed
```

**2. The credential Secret** `blender-mcp-s3` in the release namespace (name
from `renderStorage.existingSecret`), with keys `accessKey` and `secretKey`
(overridable with `renderStorage.existingSecretKeyAccess` /
`existingSecretKeySecret`). The s3-config Secret stores the identity as JSON
under `seaweedfs_s3_config`, which cannot be `secretKeyRef`'d key-by-key, so
publish the pair as discrete keys:

```fish
kubectl -n blender-mcp create secret generic blender-mcp-s3 \
  --from-literal=accessKey=(kubectl -n seaweedfs get secret seaweedfs-s3-identity \
      -o jsonpath='{.data.seaweedfs_s3_config}' | base64 -d \
      | jq -r '.identities[0].credentials[0].accessKey') \
  --from-literal=secretKey=(kubectl -n seaweedfs get secret seaweedfs-s3-identity \
      -o jsonpath='{.data.seaweedfs_s3_config}' | base64 -d \
      | jq -r '.identities[0].credentials[0].secretKey')
# Read back one key as proof the Secret has the pair (never print both):
kubectl -n blender-mcp get secret blender-mcp-s3 -o jsonpath='{.data.accessKey}' | base64 -d; echo
```

To update an existing Secret, add `--dry-run=client -o yaml | kubectl apply -f -`
to the `create` line. A missing `blender-mcp-s3` leaves the pod in
`CreateContainerConfigError` (the `secretKeyRef`s are hard-wired, no `optional`).
A scoped identity needs `Read:<bucket>` / `Write:<bucket>` on `blender-renders` to
upload and to serve links.

### 12.2 Values

`helm/local/values.g2.yaml` (the lab site file) carries the enabled block:

```yaml
renderStorage:
  enabled: true
  endpoint: "http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333"
  publicEndpoint: "https://seaweedfs-s3.pcai-se-ai-application.hst.rdlabs.hpecorp.net"
  bucket: "blender-renders"
  prefix: "renders/"
  linkTtlSeconds: 3600
  existingSecret: "blender-mcp-s3"
  existingSecretKeyAccess: "accessKey"
  existingSecretKeySecret: "secretKey"
```

| Key | Default | Meaning |
|---|---|---|
| `renderStorage.enabled` | `false` | Master switch. `false` renders no S3 env; `look` behaves exactly as before. |
| `renderStorage.endpoint` | `""` | In-cluster S3 API the server uploads to (`http://`/`https://`, path-style, SigV4, fixed region `us-east-1`). Required when enabled. |
| `renderStorage.publicEndpoint` | `""` | Browser-reachable host presigned GET links are signed for; empty = `endpoint`. Signing is local; a link signed for the wrong host fails `SignatureDoesNotMatch` at the S3 gateway. May be emptied. |
| `renderStorage.bucket` | `""` | Existing bucket. Required when enabled. |
| `renderStorage.prefix` | `renders/` | Key prefix inside the bucket; blank = server default `renders/`; a non-empty value is normalised to `<prefix>/` (never the bucket root). May be emptied. |
| `renderStorage.linkTtlSeconds` | `3600` | Presigned-link lifetime; the server clamps to 60..604800 (SigV4's 7-day ceiling). May be emptied (server default 3600). |
| `renderStorage.existingSecret` | `""` | Operator-created Secret carrying the S3 key pair. Required when enabled. |
| `renderStorage.existingSecretKeyAccess` / `.existingSecretKeySecret` | `accessKey` / `secretKey` | Key names inside that Secret. |

While enabled, an empty `endpoint`, `bucket` or `existingSecret` **fails the
render** (`renderStorage.<key> is required when renderStorage.enabled is true`);
`publicEndpoint`, `prefix` and `linkTtlSeconds` may be empty (the server applies
its defaults). With `enabled: false` no `BLENDER_MCP_S3_*` env is rendered, even
if the other keys are filled in.

### 12.3 Rollout order — Secret first, then the new image, then values, then re-pin

1. **Bucket + Secret first** (§12.1) — before the values apply.
2. **Release and roll out the new server image.** The `v0.1.1` server image
   predates `renderStorage` and ignores the `BLENDER_MCP_S3_*` env: with it,
   `look` keeps returning inline base64 even after the env vars appear. The new
   server image ships with the next chart version (`./automation.sh <version>`
   on a Docker host); the sidecar image is unchanged.
3. **Apply the values** — `renderStorage.enabled: true` and the block above.
   Confirm the pod runs the new image and carries the seven env vars on the
   `blender-mcp` container (not the sidecar):
   `kubectl -n blender-mcp get deploy blender-mcp -o yaml | grep -A2 'BLENDER_MCP_S3'`.
4. **Re-approve the tool pins in the gateway — the RE-PIN step.** The fleet
   gateway (G2) runs with **`toolPinMode: block`**: a tool definition
   (description + inputSchema + annotations) is fingerprint-pinned, and a changed
   definition is withheld from the offered surface (and refused on dispatch)
   until an operator re-approves it. `look` gains the `base64` argument and a
   rewritten description, and `get_addon_status`'s description now documents
   `s3_configured` — so after this rollout **both pins show as changed/withheld**
   and `look` / `get_addon_status` disappear from the gateway's offered tools
   until you re-approve them in the gateway admin's **Tool-definition pins**
   card (the same lever is `POST /admin/tool-pins/clear` with `{server, tool}`).
   This is unlike the `tools.allowCodeExec` env flip, which changed no tool
   definition and therefore required no re-approval. All other blender-mcp tools
   keep their pins.

### 12.4 Verification

```fish
# 1) status: s3_configured flips to true (sidecar still connected)
mcp_call get_addon_status '{}'
# -> {"connected": true, "host": "127.0.0.1", "port": 9876,
#     "code_exec_enabled": false, "safe_mode": true, "s3_configured": true,
#     "data_dir": "/data", "addon_version": "2.6.6", "addon_protocol": 21,
#     "blender_version": "4.5.18"}

# 2) default look: ONE text block (no image), caption + presigned link
mcp_call look '{"mode":"camera","max_size":512,"samples":8}'
# -> "Camera render saved to /data/renders/camera-<ts>-<hex>.png (<N> bytes,
#     <W>x<H>; 8 samples, <S>s; Cycles CPU). Render link (valid until
#     <YYYY-MM-DDTHH:MM:SSZ>): https://seaweedfs-s3.<cluster-domain>/
#     blender-renders/renders/camera-<ts>-<hex>.png?X-Amz-..."

# 3) inline mode still works: image block + caption with the same link
mcp_call look '{"mode":"camera","max_size":512,"samples":8,"base64":true}'
# -> content[0] is the PNG image block; content[1].text ends with the link

# 4) the PNG is on the PVC AND uploaded to the bucket
kubectl -n blender-mcp exec deploy/blender-mcp -c blender-mcp -- ls -la /data/renders
python3 SeaweedFS/s3_helper.py ls blender-renders/renders

# 5) the presigned link serves the PNG until its TTL expires
set -l LINK "https://seaweedfs-s3.<cluster-domain>/blender-renders/renders/camera-<ts>-<hex>.png?X-Amz-..."
curl -sS -o /tmp/render.png $LINK
file /tmp/render.png          # PNG image data
```

- `s3_configured: true` proves the server sees a full, valid config; it does not
  prove the bucket exists or the credentials can write. Steps 2 and 4 do.
- **Without S3** the default `look` returns the caption plus `No inline image was
  returned (base64=false) and render links are not configured; pass base64=true
  to get the image inline.` — expected, not an error.
- **On upload/presign failure** the result is still not an `Error:`: the caption
  carries `Render link unavailable: <detail>. Pass base64=true to get the image
  inline.` and the PNG stays on the PVC. The detail names the bucket/key or the
  missing env var, never credentials or a signed URL.

**Presigned URLs are capability URLs.** Anyone holding the link can GET that
render until it expires; the API key is not checked on that GET. Lower
`linkTtlSeconds` if the link will pass through chat transcripts or shared logs.
The object stays in the bucket and the PNG on the PVC after expiry — `look`
never deletes either; remove objects with
`python3 SeaweedFS/s3_helper.py rm blender-renders/renders/<file>` (or a bucket
lifecycle rule) when you need to.

## See also

- [`../helm/values-examples/`](../helm/values-examples/README.md) — paste-ready values (G2, hosted trial, hardened overlay).
- [`../helm/values.yaml`](../helm/values.yaml) — every key with its default and inline comments.
- [`../helm/templates/NOTES.txt`](../helm/templates/NOTES.txt) — the post-install notes rendered by Helm (Secret bootstrap, endpoints, smoke curl, posture, GPL).
- [`../blender/README.md`](../blender/README.md) — sidecar image, pinned versions, GPL notices.
- [`FEATURES.md`](FEATURES.md) — tool behavior, safe-mode policy table, state model.
- [`VERIFICATION.md`](VERIFICATION.md) — layer-by-layer proof.
