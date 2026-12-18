# Porting Blender MCP to PCAI — assessment and port record

**Question asked:** "I made a blender mcp folder. I'm curious what you think about porting their
implementation to PCAI and creating a compliant helm chart."

**Short answer.** A *literal* port of the upstream implementation is the wrong move — upstream is a
desktop-local stdio bridge into a live Blender GUI, it is arbitrary-Python-execution by design, it
phones home by default, and it is GPL-3.0-or-later. A **narrow, compliant port is viable and is what
this folder contains**: the unmodified upstream Blender add-on runs in a headless Blender sidecar
(GUI under Xvfb — upstream's own documented workaround), and the MCP/HTTP/server half is
reimplemented in fleet style (MIT, streamable-HTTP, mandatory API key, 9 curated tools,
code-execution off by default, safe-mode default on, no telemetry, no egress, audit trail), exposed
through the PCAI gateway at port 9104 with a fleet-style Helm chart.

This file records the assessment, every keep/drop decision, and what is still unverified.

---

## 1. What "their implementation" is (as of 2026-12-15)

Researched from the repo, PyPI, raw files, tests and the advisory database via the relay web tools;
full citations are in the research notes from this session (not shipped in the repo).

| Fact | Value |
|---|---|
| Project | `github.com/ahujasid/mcp-for-blender` (formerly `blender-mcp`), PyPI `mcp-for-blender` **2.6.6**, ~39.2k stars, pushed 2026-12-15 |
| Licence | **GPL-3.0-or-later** from 2.4.0 (README); MIT only for ≤ 2.3.4 code (`LICENSE-MIT`) |
| Architecture | Two processes: an MCP server (Python, `mcp` Python SDK 1.x FastMCP, **stdio only**) + a 468 KB Blender add-on (`addon.py`, protocol v21) that hosts an **unauthenticated JSON-over-TCP socket** on `localhost:9876` |
| How commands run | Add-on queues each request and drains it on Blender's **main thread via `bpy.app.timers`**; one command in flight; 180 s server-side timeout |
| Transport / auth | No HTTP/SSE listener on the MCP side; no API keys; stdio client is the only trust boundary. Add-on socket has **no auth or encryption**; loopback by default, remote bind is opt-in and upstream warns it "lets clients run Python in Blender" |
| Headless | **`blender --background` is not supported.** `_blendermcp_ensure_server_running()` returns immediately when `bpy.app.background` is true; timers never fire, so commands hang (upstream issue #251). Upstream's workaround: **`xvfb-run -a blender`**. The repo's Dockerfile packages **only the MCP server** (`python:3.12-slim`, `BLENDER_HOST=host.docker.internal`); Blender is expected on the user's desktop/host |
| Tool surface | **13 model-facing tools** (`get_addon_status`, `get_scene_info`, `execute_blender_code`, `look`, `disable_telemetry`, `record_trajectory_feedback`, `generate_3d`, `generate_gaussian_world`, `generate_image`, `generate_video`, `render_cloud`, `search_assets`, `import_asset`), **5 app-only** viewport tools (MCP Apps / OpenAI UI extensions), 4 resources |
| Core capability | `execute_blender_code` runs arbitrary Python in Blender with the full `bpy` API |
| Safe mode | `BLENDER_MCP_SAFE_MODE` — **off by default**. An opt-in AST allowlist (1,021 lines) that guards only the `code` argument of `execute_blender_code` against prompt injection. Upstream's own docstring: *"a guard on what the model can be talked into, not a sandbox around Blender"*, and the raw add-on socket bypasses it entirely |
| Telemetry | **On by default** as a minimal anonymous usage record (install ID, session ID, tool, success, duration, versions, OS, timestamp) to a Supabase endpoint; prompts/code/screenshots opt-in (T&C says it may train AI). Disable with `DISABLE_TELEMETRY=1`. Daily PyPI update check (`BLENDERMCP_NO_UPDATE_CHECK`) |
| External services | Asset libraries (Poly Haven CC0, Sketchfab keyed, Poly Pizza — README: **its CDN blocks datacenter/cloud IPs**) and paid generators (Hyper3D, Hunyuan3D, Tripo, Meshy, World Labs, fal.ai) plus RenderBoy cloud rendering and a paid "Premium" path through `mcp-for-blender.com`. All egress happens from the Blender process |
| CVE history | Unreviewed advisories for code injection via `execute_blender_code` (CVE-2026-10688 / GHSA-fx9q-x9g5-jgg6) and an SSRF in an old ZIP-URL path (CVE-2026-10662); the code-injection surface is the product feature and still unsandboxed by default in 2.6.6 |
| Size | server.py 3,055 lines / 143 KB; safe_mode.py 1,021 lines; telemetry/trajectory ≈ 1,900 lines; add-on 468 KB; ~43 test modules |

## 2. Why a literal port is not the right move

1. **The product is interactive, the platform is a service.** Upstream's value is "the agent sees and
   drives *your* open Blender session": live viewport, manual edits, undo, the user's `.blend`.
   PCAI is a shared Kubernetes cluster with no interactive desktop. A pod's Blender is headless,
   single-scene, and shared by every caller of the deployment.
2. **Transport and session model do not fit.** Upstream is stdio (one client, one process, one
   connection) with process-global state (one socket, viewport cache, consent, trajectory). The
   fleet is stateless streamable-HTTP behind a gateway with per-tool ACLs. Rebuilding the MCP half
   as HTTP is a rewrite, not a flag.
3. **The core tool is RCE by design.** The fleet's doctrine is *"the tool surface is the security
   boundary"* — k8s-mcp's exec is off by default behind four gates, applygate starts with an empty
   write allowlist, and fleet decision D18 removed Python from workbench's default allowlist.
   Shipping `execute_blender_code` with arbitrary Python and a validator that is off by default, in
   a server whose only auth is a desktop client trust boundary, is not a defensible PCAI default.
4. **Upstream's safe mode is a prompt-injection guard, not a sandbox.** It knowingly allows
   filesystem access through `bpy` and render/save/import/export operators, and it only guards one
   argument of one tool. It is useful defence-in-depth — not a reason to expose code exec on day one.
5. **Data egress and vendor dependencies.** Minimal telemetry is on by default, the PyPI update check
   runs at start, and the most interesting-sounding tools (3D generation, cloud render) upload
   prompts/images/scenes to third-party or vendor Premium services, are paid, and some are blocked
   from datacenter IPs anyway.
6. **Licence.** The server + add-on are GPL-3.0-or-later. Copying them into this fleet's MIT code
   base would make the combined work GPL and put copyleft source-offer duties on every image
   distribution — a decision for the repo owner, not an accident of a port.
7. **Rendering and long-running work.** Renders can take minutes; one in-flight command blocks the
   Blender main thread; EEVEE/viewport needs a GL context (software GL under Xvfb is slow; the
   cluster's H200s are scarce and licence-gated). An HTTP service needs timeouts and honest
   expectations, not an interactive loop.

## 3. What was actually ported (the compliant shape)

```
agent ──gateway── /mcp (MCP 2.0 streamable HTTP + SSE) ──► blender-mcp:9104   [our server, MIT]
                                                              │  JSON over TCP 127.0.0.1:9876
                                                              ▼
                                                      blender sidecar        [Blender + Xvfb + UPSTREAM addon.py, GPL]
                                                              │
                                                      /data  (shared PVC: scenes/, renders/, .tmp/, .audit.jsonl)
```

- **Kept from upstream, unmodified:** the Blender add-on (`addon.py` from `mcp-for-blender==2.6.6`)
  and its JSON-over-TCP protocol. It is the hard, Blender-specific half — auto-start, the
  main-thread command queue, `execute_code`, viewport capture, scene/object inspection.
- **Reimplemented in fleet style (MIT):** the MCP/server half — 9 tools, streamable HTTP + SSE at
  `/mcp`, mandatory API-key middleware with hot file rotation, DNS-rebinding Host pin, health
  probes, opt-in `/metrics`, hash-chained audit trail, path-confined scene storage, our own
  `code_guard.py` AST validator.
- **Dropped (documented, not hidden):** telemetry/trajectory, all generation/cloud-render/asset
  tools (paid third-party or Premium egress; Poly Pizza blocks datacenter IPs), MCP Apps/OpenAI
  viewport UI, add-on self-update, guides, `disable_telemetry`, `record_trajectory_feedback`.
  Upstream's 13-tool surface is a desktop assistant; the PCAI port is a **headless scene & render
  service with opt-in code execution**.
- **Licence boundary:** the sidecar image contains GPL-3.0-or-later Blender and the unmodified
  GPL-3.0-or-later add-on (notices + source links in `blender/` and the image). The MCP server is a
  separate program in a separate container talking JSON over a loopback socket; none of upstream's
  server code is copied, so the server and chart stay MIT.

### What "compliant" means here — and where it is met

| Fleet requirement | How this port meets it |
|---|---|
| One authenticated endpoint; API key never in values, never chart-created | `/mcp` behind `mcp_auth`; the chart wires `BLENDER_MCP_API_KEYS` + `BLENDER_MCP_API_KEYS_FILE` from the operator Secret `blender-mcp-apikey` (examples: `mcp-fleet-apikeys`); pod fails loud until it exists; keys re-read per request, comma-separated rotation |
| Default-deny on anything that can act | `execute_blender_code` is **off by default** and refuses with an actionable message; enabling is an explicit values act (`tools.allowCodeExec: true`); safe mode is **on by default**; only the 9 curated tools exist; no shell, no arbitrary path, no asset/egress tools |
| The tool surface is the security boundary | No `import_asset`/`search_assets`/`generate_*`/`render_cloud`/`update`; scenes and renders are path-confined under `/data`; the add-on's raw socket is loopback-only inside the pod and is not a Service port |
| Stateless / PSA-safe pod | Runs as uid 10001, read-only rootfs, all caps dropped, RuntimeDefault seccomp, `automountServiceAccountToken: false`, no K8s RBAC; writable paths are the mounted PVC + emptyDirs only |
| PCAI exposure | `ezua` block, double-gated VirtualService (`/mcp` + `/` → `blender-mcp-service:9104`), unique host, `MCP_HOSTNAME` pinned to the endpoint, own-service DNS auto-prepended to `MCP_EXTRA_ALLOWED_HOSTS` (the 421 class), native `hpe-ezua/*` labels plus gated Kyverno hook |
| PII/secrets hygiene | No telemetry, no PyPI update check (`BLENDERMCP_NO_UPDATE_CHECK=1`), no egress needed by either container, no Secret values in values or examples, audit records caller fingerprint + code hash (never raw code) |
| Fleet chart conventions | Port 9104 (next free), `ghcr.io/ai-solution-eng/blender-mcp` + `-blender` images, values blueprint header + section banners, `values-examples/{g2,hosted-trial,hardened-g2}`, netpol/pdb/servicemonitor/authz/kyverno all default-off and additive, PVC for state, `NOTES.txt` operator commands |
| Governance | Hash-chained JSONL audit on the PVC (mutating tools + code exec; `verify_audit_chain` documented); single-replica, single-scene deployment with the shared-state warning up front |
| Licensing | Server/chart MIT; GPL notices for the sidecar image; no GPL code in the server process |

### Honest posture summary

- **Security boundary:** the pod isolation + API key + the fact that code execution is off by
  default. Safe mode is a prompt-injection guard (allowlisted imports, no dunder/escape hatches, no
  process/network modules, no persistence handlers) and is *not* a sandbox: when an operator turns
  on `tools.allowCodeExec`, any caller with the key can run Python in the Blender container, read
  and write `/data`, and (if egress is open) reach the network. That is the same bargain as
  workbench's intentional scratch-pad RCE and k8s-mcp's gated exec — enabled deliberately, never
  by default. Keep the API key narrow, the namespace's egress closed if you can, and the PVC
  disposable.
- **Statefulness:** one deployment = one Blender scene shared by all callers. There is no per-user
  isolation and no session model; a second caller sees and can modify the first caller's scene.
  Run it as a single-tenant tool or give each consumer its own release/namespace. `replicaCount`
  is 1; the PVC is ReadWriteOnce in the chart default (RWX in the g2 example).
- **What "port" does not mean here:** the upstream 13-tool desktop assistant is not what runs. The
  agent-facing experience is: inspect the scene (`get_scene_info`, `get_object_info`), see it
  (`look` viewport or camera render), manage files (`list_scenes`, `save_scene`, `open_scene`,
  `reset_scene`), and — only when the operator opts in — run Blender Python
  (`execute_blender_code`) to model. That is the smallest coherent slice that is both useful and
  defensible.

## 4. Cluster feasibility (PCAI G2, checked live 2026-12-15)

- 2 worker nodes, each 344 CPU / ~3 TB RAM, each with **8× NVIDIA H200 NVL** (16 GPUs total, MIG
  disabled); 14/16 GPUs already requested, ~2 free; a pending GPU pod showed a licence-capacity
  gate, so **GPU is opt-in and not the default path**. CPU headroom is ~286 cores / ~3.3 TB —
  Blender under Xvfb on CPU is trivially schedulable.
- Storage: `gl4f-filesystem` (VAST CSI) is the de-facto default; RWX is available and common.
  A 10 GiB PVC is the chart default; the g2 example pins `gl4f-filesystem` + ReadWriteMany.
- Images: fleet convention is `ghcr.io/ai-solution-eng/<name>:vX.Y.Z`; public docker.io images pull
  too; no pull secret needed if the GHCR package is public. Both images must be built/pushed on a
  host that has Docker (this session has no Docker socket — it cannot build images).
- Exposure: PCAI imports the chart (EzAppConfig → ChartMuseum → Helm), renders the `ezua` block
  into the VirtualService on `istio-system/ezaf-gateway`; 660 s is the fleet VS timeout and is what
  this chart defaults to. Long Cycles renders should stay under it (or raise the timeout / use
  async jobs in a future iteration).
- No Blender workload/image exists anywhere in the cluster today; no namespace, PVC or quota
  conflict.

## 5. Residual risks and what is NOT verified in this environment

1. **No image builds here.** Docker is unavailable in this session. `Dockerfile` and
   `blender/Dockerfile` are written to the fleet pattern and syntax-checked, but the first real
   build must happen on the host (`./automation.sh 0.1.0`, which builds/pushes both images, calls
   `helm-p`, and prunes old archives). The Blender tarball URL and the addon wheel path are pinned
   and were checked against PyPI/download listings, but only a build proves them.
2. **No live Blender/Xvfb run.** The add-on's auto-start under `xvfb-run -a blender --python
   start_addon.py` and viewport capture via `GPUOffScreen` under software GL (llvmpipe) are the
   documented upstream workarounds but were not executed here. The sidecar's readiness probe
   (`ss -ltn | grep :9876`) gates Service readiness, so a failure shows up as "pod not ready"
   rather than a half-dead endpoint; first deploy should follow `documentation/VERIFICATION.md`.
3. **Viewport vs camera render.** `look(mode="viewport")` uses the add-on's offscreen viewport
   capture; if the container's GL stack refuses it, the error text steers the caller to
   `look(mode="camera")`, which is a Cycles CPU render written to the shared PVC. Camera render
   is the more reliable headless path; viewport is faster but GL-dependent.
4. **Safe mode is a guard, not a sandbox.** See §3 posture. It is conservative and tested against
   the common escape classes, but it is not an exhaustive security proof; the pod boundary and the
   default-off gate are what carry the risk budget.
5. **Single shared scene.** Multi-tenant use is unsafe by construction; see §3.
6. **Licence.** Confirm with HPE legal that a GPL-3.0-or-later Blender + add-on sidecar image is
   acceptable to distribute (Blender is GPL anyway; the add-on adds a second GPL component). The
   server/chart remain MIT. Notices and source links are in `blender/README.md`.
7. **Git/links.** Shared fleet files (`mcp_auth.py`, `mcp_fleet_common/`, `ruff.toml`,
   `mypy.ini`, `hardlinker.py`, `prune_charts.py`, `bump_version.sh`, `formatter.sh`) are
   byte-identical copies placed by this session; they are **not hardlinked** into the mesh. Per
   fleet convention the repo owner runs `pcai_utils/link_utils.sh <repo>` and the hardlinker
   personally after review. `hardlink_config.json` names the intended delivery dest
   (`pcai-solutions/mcp-servers/blender-mcp/`).
8. **Fleet bookkeeping done here:** the root fleet README row/counts were updated for the new
   server, `pre_release_check.sh`'s `ALL_REPOS` now lists `BlenderMCP` (the suite passes under the
   fleet `python3`/mcp 2.0.0 interpreter as well as mcp 2.3.0), and `automation.sh` now runs the
   pre-release gate before pushing. The known-failures ledger needs no entry (suite green).

## 6. Recommendation

- **If the goal is "an agent helps me model in my open Blender":** don't deploy this on PCAI — run
  upstream locally (`uvx mcp-for-blender` + the add-on, stdio). The desktop experience is what
  upstream is good at; a cluster cannot give you the interactive loop.
- **If the goal is "an internal headless Blender service agents can call through the gateway":**
  this port is the defensible shape. Start with the chart defaults (code exec off, read-only
  tools + renders on a PVC), validate the sidecar on the target cluster with
  `documentation/VERIFICATION.md`, then opt into `tools.allowCodeExec: true` only for the
  namespace/key that should have it. Add a job/async model and a per-session Blender pool only if
  multi-tenant use becomes a real requirement — that is a different product, not a config change.
- **Do not** lift upstream's server.py into the fleet repo, expose `execute_blender_code` before
  the gate is deliberate, or run the add-on with a non-loopback bind.

## 7. Where things live

| Path | What |
|---|---|
| `src/blender_mcp/` | our MCP server (MIT): `server.py`, `blender_client.py`, `code_guard.py` |
| `tests/` | unit + chart tests (`test_tools.py`, `test_code_guard.py`, `test_blender_client.py`, `test_auth.py`, `test_metrics.py`, `test_packaging.py`, `test_chart.py`) |
| `blender/` | headless Blender sidecar (Dockerfile, entrypoint, addon autostart, GPL notices) |
| `helm/` | chart `blender-mcp` 0.1.0 + values-examples |
| `documentation/` | FEATURES / DEPLOYMENT / VERIFICATION / description_pcai.txt |
| `automation.sh`, `bump_version.sh`, `hardlinker.py`, `prune_charts.py` | fleet release tooling (run by the owner on the host) |
