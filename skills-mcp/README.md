# skills-mcp

Serves the team's **markdown skills** over MCP 2.0, so any agent can discover
them by name instead of cloning a repo or pasting a 2,000-word prompt. Each
person can also keep private skills and update them from the UI or an agent.

A *skill* is a directory containing a `SKILL.md`: a name, a one-line
description, and instructions. The skills themselves stay files in git
([`ai-solution-eng/tools`](https://github.com/ai-solution-eng/tools) →
`skills/`). This server is the delivery van.

## Five tools: three read, two write

| Tool | What it does |
| --- | --- |
| `list_skills()` | every visible skill: `name`, `description`, `has_files`, `tier`; private rows add `version`; plus `count` + `source` |
| `get_skill(name, tier?)` | that skill's full markdown, its `files`, resolvable `related` skills, and signed `downloads` links for team files; private skills also return `version` + `sha256`. Pass `tier` (`"team"` / `"private"`) when a name exists in both tiers |
| `get_skill_file(name, path, tier?)` | one file inside a skill (utf8 or base64); same optional `tier` |
| `create_private_skill(name, description, body)` | create **your** private skill at `v1`; refuses an exact private-name collision; never updates |
| `update_private_skill(name, description, body, expected_version)` | append a new version when `expected_version` matches the current one; stale → conflict; no delete |

Skill names are **arguments, never tools**. The PCAI LLM gateway grants MCP
tools per key, default-deny, with no wildcard — one tool per skill would mean
every new skill is invisible and uncallable until a human adds a grant row.
The catalogue is data. The tool set stays small and fixed: the two write tools
are a deliberate addition, and each one needs a gateway grant row for any key
that should use it.

**Create vs. update is the agent's call.** It reads `list_skills` and compares
the descriptions; the server does **not** compare them. Same job → update the
existing private skill; genuinely new → create. The server only refuses an
exact private-name collision. Both write tools need a **named identity** (a
personal/minted key or an SSO session); the shared operator key is anonymous
and read-only.

## File delivery (team skills)

`get_skill` returns a `downloads` entry per team-skill file:
`{path, bytes, sha256, local_path, source, url, expires_at}` — and a
`provenance` entry for `.skills/<skill>/.source.json`. Each URL is a
short-lived (5 min) HMAC-signed link scoped to one item and the caller's
visibility. The agent's machine resolves each `local_path` against the
**current project root** (its working directory) — so everything lands under
that project's `.skills/<skill>/` — and verifies `sha256` before running; the
source never enters the model's context.

- `local_path` is relative to the project root and keeps the skill name on
  disk. Everything for a skill lives together under `.skills/<skill>/`; the
  provenance manifest records the skill,
  tier, `fetched_at`, the `source` block (origin/ref/commit), and each file's
  path, hash and local path. Save it at `.skills/<skill>/.source.json`.
- The link base is `SKILLS_PUBLIC_URL`, else `https://<MCP_HOSTNAME>`. It must
  be reachable from the user's machine. `/files/*` is not behind SSO (the signed
  token is the auth); keep it out of the edge AuthorizationPolicy path list.
- If the file — or the provenance manifest — changed since `get_skill`, the
  endpoint returns **409**; call `get_skill` again for fresh links and hashes.
- Ask the user before writing to disk or running anything. The server only
  serves bytes; it never executes them.
- Private-skill files are not delivered yet. `get_skill_file` remains for
  reading small docs inline; prefer `downloads` + local execution for scripts.

## How team skills get in

```
bundled snapshot (baked into the image)  -> seeds the working copy on boot
working copy    (/data/skills-current)   -> what the tools read
GitHub          (same public tarball)    -> replaces the working copy, on demand or every 4 h
```

**The rule: git wins, always.** A refresh *replaces* the working copy — never
merges. It validates before swapping, so a bad pull keeps the old catalogue
serving. The pod is a cache; the repo is the truth.

## The model (model C)

| Action | Where | Effect on you | Effect on others |
| --- | --- | --- | --- |
| Merge a skill to `tools/skills` | GitHub | you see it | **everyone sees it** |
| Disable a skill | UI toggle | you don't see it | nothing |
| Create / update a private skill | UI editor or MCP write tools | you see it | **nobody sees it** |
| Delete a private skill | UI only | it and its history are gone | nothing |

`visible = every global skill − your disabled list + your private skills`. A private skill
with the same name as a global one is **not** a replacement: both are listed, one per
`tier` (`"team"` and `"private"`). Fetching by bare name returns both as candidates;
call again with the same name and `tier` to choose. Nothing is hidden.

Private skills are **versioned**. Every accepted create/update appends an immutable
copy under the hidden `.history/<skill>/` directory; the active `SKILL.md` is always
the latest version (`v1`, `v2`, …). An update must name the version the caller last
read — a stale version is refused, never merged or overwritten. The last 20 versions
are kept. The UI editor uses the same version check, so a human and an agent can't
silently clobber each other. Delete removes the skill and its history and is only
available in the UI.

## Browser + personal API

| Route | What |
| --- | --- |
| `GET /` | catalogue, sidebar, reader |
| `GET /skills/{name}` | skill page; files are clickable |
| `GET /skills/{name}/file/{path}` | read-only file viewer: markdown rendered, images previewed, text/code shown escaped, binaries download; `?raw=1` serves the bytes |
| `GET /skills/{name}/raw` | raw `SKILL.md` body |
| `GET /me` | your identity, token panel (copy button on mint), disabled list, private skills (edit / bulk delete) |
| `POST /me/token` · `POST /me/token/rotate` | mint / rotate your token (shown once) |
| `POST /skills/{name}/toggle` | disable/enable for yourself |
| `GET /api/me` | JSON state for the above |

Identity for these comes from `auth.resolve`: an API key, or a trusted SSO header.
Without either, the UI renders read-only and says "anonymous".

## Admin endpoints (same API key as /mcp)

| Endpoint | What it does |
| --- | --- |
| `POST /admin/refresh` | fetch `SKILLS_SOURCE_URL/<ref>` → extract only `SKILLS_SOURCE_PATHS` → parse → **abort if 0 skills** → new release dir → atomic symlink swap → prune to 3. Failure = HTTP 502 and the old catalogue keeps serving. |
| `GET /admin/status` | what is served (origin/ref/commit/refreshed_at/count/warnings/source_dir) plus refresh config and the last error. |
| `GET /healthz` | probes, key-free: `{"status","server","skills","origin"}`. |

## Run it locally

```bash
uv venv --python 3.12
uv pip install -e .
SKILLS_MCP_API_KEYS=devkey .venv/bin/skills-mcp --transport streamable-http --port 9101
```

```bash
curl -s localhost:9101/healthz                       # probes are key-free
curl -s -X POST localhost:9101/mcp \
  -H 'Authorization: Bearer devkey' \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

## Configuration

| Env var | Default | Meaning |
| --- | --- | --- |
| `SKILLS_MCP_API_KEYS` | *(unset)* | Comma-separated keys for `/mcp` **and** `/admin/*`. **Unset = fail open** (local only). |
| `SKILLS_STATE_DIR` | `/data/state` | Per-identity JSON: disabled skills + minted token hash. Needs the PVC. |
| `SKILLS_PRIVATE_DIR` | `/data/private` | Per-identity private skills (`<id>/<skill>/SKILL.md`, plus hidden `.history/`). Needs the PVC. |
| `SKILLS_TRUST_PROXY_IDENTITY` | `"false"` | Believe `X-Forwarded-User` from an SSO proxy. Only safe with a NetworkPolicy limiting ingress to that proxy. |
| `SKILLS_SOURCE_PATHS` | `skills` | Comma list of folders in the repo to load. The demo/team switch. |
| `SKILLS_SOURCE_URL` | *(unset)* | Tarball base URL. Unset = refresh disabled, bundled snapshot only. |
| `SKILLS_SOURCE_REF` | `main` | Branch, tag or commit sha to fetch. |
| `SKILLS_REFRESH_INTERVAL_S` | `14400` | 4 h timer. `0` disables it (the endpoint still works). |
| `SKILLS_ROOT` | `/data` | Where `releases/` and the `skills-current` symlink live. |
| `SKILLS_BUNDLED_ROOT` | `/opt/skills-bundled` | The snapshot baked into the image. |
| `MCP_HOSTNAME` | *(chart sets it)* | Pinned public FQDN. **Required when gateway-fronted** or every request is a 421. Also the default base for signed file-download links. |
| `MCP_INTERNAL_URL` | *(chart sets it)* | In-cluster HTTP MCP URL shown on the how-to-connect page for gateway setup. |
| `SKILLS_PUBLIC_URL` | *(derived)* | Explicit base URL for file-download links. Default: `https://<MCP_HOSTNAME>`, else `http://127.0.0.1:9101`. |
| `SKILLS_DOWNLOAD_SECRET` | *(ephemeral)* | Optional HMAC key for signed download tokens. Default: random per process; set a shared value if you run more than one replica. |

## Deploy

`helm/` is a PCAI-ported chart (VirtualService on `istio-system/ezaf-gateway`).
Import it as an EzAppConfig. The server needs **zero Kubernetes RBAC**: it reads
files, not the cluster.

### Keeping private skills across a reinstall

The chart-created PVC carries `helm.sh/resource-policy: keep`, so uninstalling
the app leaves it in place; a reinstall finds it by name and reuses it
(`lookup` in `pvc.yaml`), so private skills, disabled lists and token hashes
survive. This only holds while the **namespace** (and the PVC) survives:
deleting the namespace or the PVC still wipes the data. If your app-delete flow
removes the namespace, back up the PVC first or set `persistence.existingClaim`
to a PVC you manage separately.

A release moves the image and the chart together:

1. Bump `pyproject.toml`'s version and `helm/Chart.yaml`'s `appVersion` when
   the image changes; bump `helm/values.yaml`'s `image.tag` to match. The chart
   `version` moves independently — a values-only change bumps only that
   (for example chart `0.7.6` with appVersion `v0.7.4`).
2. Build for the cluster architecture and push:
   `docker buildx build --platform linux/amd64 --push -t ghcr.io/ai-solution-eng/skills-mcp:v0.7.4 .`
   Keep the GHCR package public (or set `imagePullSecrets`).
3. `helm package helm` → `skills-mcp-0.7.6.tgz`; upload it to ChartMuseum.
   ChartMuseum will not overwrite an existing chart version, so a new image
   needs a new chart version.
4. Update the EzAppConfig: `spec.chartVersion` to the new chart version and,
   if `spec.values` pins `image.tag`, update that too. Apply it and wait for
   `status.status: ready`.
5. Grant `create_private_skill` and `update_private_skill` to the keys that
   should write (gateway grants are per tool), and make sure those callers use
   a named identity, not the shared operator key.
