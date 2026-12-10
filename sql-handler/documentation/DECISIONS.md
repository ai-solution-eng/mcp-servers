# Decision log — SQLhandler-local

> The CANONICAL decision log lives OUTSIDE this repo at
> `/home/andrew/Code/HPE/scratch_workspace/feature-ideas-2026-09/DECISIONS.md`
> (the file docstrings cite as "DECISIONS.md" — e.g. writes.py "Design
> contract", identity.py "OAuth REVISION", §4 of the OAuth revision). That
> file is not edited from here; entries that must be citable from inside the
> repo are mirrored below. Keep this file terse — same style as the
> docstring citations.

## Dataset ACLs + identity-required gate (2026-09-30)

- **APPROVED — `datasets` ACL document in the policy file** (mutually exclusive
  with hand-written `groups` in the same file — both present is a PolicyError,
  fail-closed): `{"global": [globs], "assignments": {subject | key:sha256:<12hex>:
  [globs]}, "blocked": [globs]}`. Default-closed grant model: global is visible
  to EVERY authenticated identity, assignments ADD for that identity, blocked
  hides for everyone and WINS over any grant. Globs match `schema/name` paths
  and bare names. Identity with no assignment sees global only. Escape hatch:
  anything beyond visible/hidden (row_filter, column_masks) drops `datasets`
  and writes `groups` directly (default-open posture — hidden_tables denies).
- **APPROVED — `SQLHANDLER_REQUIRE_IDENTITY`** (default off = byte-identical):
  when set, `/mcp` + `/api/*` refuse anonymous callers with 401. Probes
  (`/health` `/ready` `/metrics`) NEVER gate — kubelet cannot carry a secret —
  and the webui shell stays open (data gated at `/api`).
- **APPROVED — resource-server JWT rung** (`SQLHANDLER_OIDC_ISSUER` /
  `_AUDIENCE` / `_JWKS_URL`): users present their SSO bearer token; verified
  via JWKS. NO client secret, NO redirect URIs — deliberately NOT the RAG
  browser-SSO pattern (D22): OAuth terminates at the gateway for browsers
  (OAuth REVISION §3); servers exposed directly verify tokens as plain
  resource servers. Optional per deployment, keys remain the baseline (§6).
- **Identity channels (unchanged ladder, now with SSO):** minted static keys
  (fingerprint-bound, `sha256:<12hex>` via audit.key_fingerprint — the raw key
  never enters a policy file or audit trail), gateway relay attribution
  (`X-MCP-Caller-Subject` over a key-valid request — attribution IS an
  authorization input, so it is signed by default and unsigned only under
  `SQLHANDLER_TRUST_RELAY_HEADERS`; audit 2026-11-12 P1-5), SSO bearer JWT
  (JWKS rung above), oauth2-proxy browser
  headers (existing trustBrowserHeaders pin — only with the workload
  AuthorizationPolicy enabled).
- **Admin keys keep working unchanged** under a `datasets` document: full
  access = one assignment `{"key:sha256:<admin-fp>": ["*"]}`. Key minting is
  the offline `scripts/mint_key.py` flow (mint → append to the api-keys
  Secret → fingerprint assignment into the policy ConfigMap; both hot-reload,
  no restart).

### Frontend administration (2026-09-30, sub-entry)

- **APPROVED — admin keys store + `/api/admin/*` + the Access-control panel**
  (three-owner split: identity-keys owns admin_keys.py/policy.py/identity.py,
  admin-api owns the server routes + MCP twins, ui-chart-docs owns the panel
  + chart + docs). `KeyEntry` = `{"fp": "sha256:<12hex>", "label",
  "created_at", "created_by", "source": "file"|"secret"}` — the RAW key is
  returned once at mint and never stored or recoverable; only the fingerprint
  persists (audit.key_fingerprint).
- **The `admins` designation is orthogonal to grants:** a top-level
  `"admins": [subject | "key:sha256:<12hex>"]` list in the policy document
  (hot-reloaded with it) decides who may CALL the admin routes; the
  `datasets` lists decide what anyone may SEE. Fail-closed: no policy, no
  admins list → nobody is admin.
- **Union matching, env-first:** the middleware matches api-keys
  (SQLHANDLER_API_KEYS/MCP_API_KEYS, Secret-sourced, `source: "secret"`) AND
  the admin-keys file store; Secret keys are read-only in the store (their
  lifecycle is the Secret's — kubectl), file keys mint/revoke via the panel.
- **The store is FILE-based on purpose** (chart mounts the Secret's key;
  SQLHANDLER_ADMIN_KEYS_FILE = the mounted path, never env-rendered):
  mtime hot-reload works on a file the way it never can on a secretKeyRef
  env var (frozen at container start — DEPLOYMENT.md §4.7.1 correction).
- **The panel shows the raw minted key once** (copyable, "store it now"
  warning); the admin credential itself lives in the page's memory only
  (X-API-Key header, never localStorage/sessionStorage).

## AEGIS scan remediation (2026-12-10)

- **APPROVED — scanner triage convention**: `# nosemgrep: <rule-id> — <reason>` on (or immediately
  above) a flagged line, only for a line proven NOT exploitable; `# secret-scan:allow` remains the
  convention for the secret engine. A real defect is fixed, never annotated away.
- **APPROVED — DuckDB statement construction lives in `sqlquote.py`**: `SET` / relation DDL /
  `DESCRIBE` interpolate an identifier position that cannot take a bind marker, so they are built
  once, there, with strict identifier validation and `'`-doubling; `engine.py` builds no such
  text. DuckDB `execute()` runs multi-statement text (verified: a quote in a configured
  `temp_directory` created a table), so the scan's CWE-89s were live, not style nits.
- **APPROVED — unkeyed `hash` column masks are REFUSED** at enforcement: an unkeyed digest of a
  low-entropy value is offline-enumerable. Keying via `SQLHANDLER_MASK_HASH_SECRET` is the
  supported path; `SQLHANDLER_MASK_HASH_ALLOW_UNKEYED=1` is the local/testing escape hatch
  (pre-2026-12 behaviour).
- **APPROVED — OIDC/JWKS transport policy**: https required; plain `http` only for a loopback or
  in-cluster name, or with `SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS=1`; redirects are never
  followed; the discovery document must claim `SQLHANDLER_OIDC_ISSUER`; a configured-but-unusable
  `REMOTE_CA_BUNDLE` refuses the fetch. The G2 in-cluster
  `http://keycloak-headless.keycloak.svc.cluster.local:8080` JWKS keeps working (allowlisted).
- **APPROVED — attach transport posture**: `sqlserver` requires TLS **and verifies the server
  certificate** (`Encrypt=yes;TrustServerCertificate=no`); a `params` pair that would weaken TLS
  is refused at parse time; `SQLHANDLER_ATTACH_ALLOW_INSECURE_TLS=1` is the single downgrade path
  (self-signed/plaintext LOCAL-DEV only). `sqlite` attaches can be contained with
  `SQLHANDLER_SQLITE_ROOT` (opt-in realpath containment, symlinks resolved).
- **APPROVED — OneLake config validation**: `FABRIC_TENANT_ID` (GUID or tenant domain) and
  `FABRIC_AUTHORITY` (bare `host[:port]`) are validated at startup, and
  `SQLHANDLER_ONELAKE_STORAGE_OPTIONS` may NOT override the credential/endpoint keys
  (`account_name`, `azure_tenant_id`, `azure_client_id`, `azure_client_secret`,
  `dfs_endpoint`, `blob_endpoint`) — those come from `FABRIC_*` only.
- **ACCEPTED RESIDUAL — the SSO session cookie carries the raw verified access token** (HttpOnly,
  `Secure` by default, SameSite=Lax, lifetime capped by the token's own `exp`, cleared on logout).
  Sealing it needs a new writer in `webui.py` plus the four raw-cookie assertions in
  `tests/test_sso_flow.py`; tracked as follow-up, not silently dropped.
