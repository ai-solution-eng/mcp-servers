# SQLhandler — AEGIS remediation wave, 2026-12-10

Same-day follow-through on the AEGIS scan `scan_bb8d28491285` (joint mode, 2026-12-10 15:50–16:03Z,
62 findings — 1 critical, 30 high, 14 medium, 17 low) whose bundle the operator copied to
`.scratch/scan_bb8d28491285/`. Four zone-partitioned implementers plus the lead did the work; two
direction-matched reviewers cross-checked it. Nothing here was accepted on inspection alone.

| | before | after |
|---|---|---|
| Tests | 1802 passed / 25 skipped / 0 failed | **1937 passed / 25 skipped / 0 failed** (+135) |
| `ruff check src` (the documented gate) | clean | **clean** |
| Findings unaddressed | 62 | **0** (32 fixed, 6 hardened, 23 false-positive, 1 accepted residual) |
| Critical / high | 1 / 30 | 0 / 0 |
| `helm lint helm` | clean | clean |
| Dep lock (`--require-hashes`) | certifi 2026.7.22 (CVE), otel-api 1.45.1 (CVE) | **certifi 2026.10.18, otel-api 1.45.2** |

Relevance rule applied (the operator's own): fix what ships in the docker image or the GitHub repo and
is a real weakness; triage — do not contort — the rest. The image ships ONLY `src/`,
`requirements-deps.lock.txt`, `pyproject.toml`, `README.md` (`.dockerignore` excludes `tests`, `bench`,
`helm`, `hardlinker.py`).

---

## 1. What was actually exploitable (and is now closed)

### 1.1 DuckDB statement construction — the scan's 15 `AEGIS-SAST-001` hits were LIVE

DuckDB `execute()` runs **multi-statement** text. The lead reproduced the primitive on the pinned
duckdb 1.5.5:

```python
EVIL = "/tmp/x'; CREATE TABLE pwned(a int); --"
con.execute("SET temp_directory='" + EVIL + "'")   # no exception; table pwned EXISTS afterwards
```

Every one of those values came from configuration an operator controls (`SQLHANDLER_DUCKDB_SPILL_DIR`,
the cgroup-derived memory budget, `SQLHANDLER_DUCKDB_MAX_TEMP_SIZE`) or from catalog identifiers — so
the CWE-89 shape was one bad config value away from DDL execution.

**Fix** — new `src/sqlhandler/sqlquote.py` is now the only module that builds these statements
(`SET`, relation DDL, `DESCRIBE`): the setting/relation name is validated against a strict identifier
regex (refused, never escaped) and the value is single-quote-doubled; the read side became a genuinely
bound query (`SELECT value FROM duckdb_settings() WHERE name = ?`). `engine.py` now builds **no** such
SQL text — all 15 flagged f-strings are gone, and the one remaining caller-SQL `EXPLAIN` re-asserts
`assert_attached_readonly(sql)` immediately before executing.

### 1.2 The other real defects

| Finding | What was wrong | Fix |
|---|---|---|
| 2 (high) | `os.system(f'bash "{scanner}" "{dest}"')` in `hardlinker.py` — a shell re-parse of a path | argv-list `subprocess.run`, captured output, 600 s bound, `TimeoutExpired` — fail-closed exit (both gates share `_run_scanner()`); regression test runs a dest named `dest"; touch pwned; echo "` and proves no injected command runs |
| 43 (med) | Unkeyed `hash` column masks: `sha256(value)` of an SSN/email is offline-enumerable, and it preserved equality across rows | Refused at enforcement (fail closed) unless `SQLHANDLER_MASK_HASH_SECRET` is set; legacy behaviour behind `SQLHANDLER_MASK_HASH_ALLOW_UNKEYED=1` |
| 33 + 49 (med/low) | `sqlserver` attaches appended `Encrypt=yes;TrustServerCertificate=yes`, and `params` could silently drop TLS further | TLS required **and** certificate verified (`TrustServerCertificate=no`); any TLS-weakening `params` pair refused at parse; single opt-out `SQLHANDLER_ATTACH_ALLOW_INSECURE_TLS=1` |
| 35 (med) | The OIDC client secret was POSTed to whatever token endpoint the discovery document named, over any scheme | Transport policy at every send site: https required (http only for loopback/in-cluster names or an explicit opt-in); refusal happens **before** the secret-bearing body is built |
| 36 (med) | A hijacked discovery document could redirect the code exchange (issuer never compared) | The document must claim the configured `SQLHANDLER_OIDC_ISSUER`, and both endpoints must satisfy the transport policy |
| 38 + 39 (med) | JWKS could be fetched over plain http, and `urlopen` followed redirects to arbitrary hosts | https-only policy + `_NoRedirectHandler` on both fetch paths (a 3xx fails closed; the redirect target is never contacted) |
| 50 (low) | An unusable `REMOTE_CA_BUNDLE` silently fell back to the system trust store | Refuses the fetch instead |
| 58 (low) | JWKS size cap was applied after reading the whole body | `resp.read(limit + 1)` and an oversize refusal |
| 40 (med) | `SQLHANDLER_ONELAKE_STORAGE_OPTIONS` could override the credential/endpoint keys | Those keys are refused; non-security tuning (retries/timeouts) still merges |
| 34 (med) | The SP secret rides in the delta-rs options dict (that IS the auth mechanism) and could surface in error text | Scrubbed at every error/log edge (`_scrub`, the `adls.py`/`gcs.py` pattern); no `exc_info` on the block-cache fallback |
| 56 + 62 (low) | A lake-derived DFS path was interpolated into a URL; `tenant_id` was interpolated into the token endpoint | `urllib.parse.quote(path, safe='/')`; `tenant_id` validated as GUID/tenant domain and `FABRIC_AUTHORITY` as a bare `host[:port]` at startup |
| 41 (med) | `sqlite` attaches are opened by the extension's own sqlite3, outside DuckDB's filesystem lockdown | Operator-config trust model documented, plus **opt-in** realpath containment `SQLHANDLER_SQLITE_ROOT` (symlink escape refused) |
| 44 (med) | Row filters from several groups were AND-composed without re-checking the structural invariant | Composition guard refuses an unbalanced filter (`(kind != 'secret') AND (1=1) OR (TRUE)` is now refused, not composed) |
| 61 (low) | Query memory recorded raw SQL text including literals | `_redact_sql_literals` on the recorded `sql`/`error`; cache keys still use the raw text |
| 54 + 60 (low) | CSRF state was a plain compare; the proxy-bypass decision trusted DNS | Constant-time compare + single-use state map; the DNS decision is documented as proxy-selection only (the fetch itself is TLS-verified and redirect-free) |
| 31 (high) | The committed secret template carried credential-shaped placeholders | Empty values plus a fill-in-a-gitignored-local-copy instruction; repo-wide grep for `REPLACE-WITH` is now 0 |

### 1.3 Dependencies (the critical finding)

`certifi 2026.7.22` (CVE-2026-144304, fixed 2026.10.18) and `opentelemetry-api 1.45.1`
(CVE-2026-126360, fixed 1.45.2) were pinned in `uv.lock` **and** in the hash-bearing
`requirements-deps.lock.txt` that the Dockerfile installs with `--require-hashes`. The workspace has no
outbound egress, so the hashes were resolved from PyPI's own JSON metadata through the in-cluster
fetcher and cross-checked in both files (identical sdist+wheel sha256 sets, sizes and upload times;
`opentelemetry-api` needs the same `typing-extensions>=4.5.0` as before). The image rebuild picks the
new pins up with no other change.

| package | before | after | wheel sha256 |
|---|---|---|---|
| certifi | 2026.7.22 | 2026.10.18 | 73191c47... |
| opentelemetry-api | 1.45.1 | 1.45.2 | 2cbd7373... |

The full 64-hex digests live in both lock files; they are truncated here so this report does not
trip the fleet secret scanner's HEX64 pass on its way into the mirror.

---

## 2. Breaking changes (all fail-loud at startup, all with an env escape hatch)

These are deliberate posture changes. Every one was checked against the shipped chart and the G2
overlay first: no shipped values file sets an unkeyed `hash` mask, a plain-http OIDC endpoint outside
the in-cluster allowlist, a self-signed `sqlserver` attach, or one of the locked OneLake storage-option
keys.

| Change | Effect | Escape hatch |
|---|---|---|
| Unkeyed `hash` column masks refused | A policy using `hash` without a keying secret now raises `PolicyError` | `SQLHANDLER_MASK_HASH_ALLOW_UNKEYED=1` (local/testing) or set `SQLHANDLER_MASK_HASH_SECRET` |
| sqlserver certificate verification | A self-signed SQL Server certificate is now refused | `SQLHANDLER_ATTACH_ALLOW_INSECURE_TLS=1` |
| TLS-weakening attach `params` refused | `sslmode=disable` / `encrypt=no` / `TrustServerCertificate=yes` … rejected at parse | same opt-out |
| OIDC/JWKS transport policy | A plain-http endpoint outside loopback/`*.svc`/`*.local` is refused | `SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS=1` (one WARNING per process) |
| OneLake config validation | `FABRIC_TENANT_ID` must be a GUID/tenant domain, `FABRIC_AUTHORITY` a bare `host[:port]`, and `SQLHANDLER_ONELAKE_STORAGE_OPTIONS` may not override credential/endpoint keys | fix the config (no insecure override by design) |

The **G2 deployment keeps working unchanged**: its JWKS is
`http://keycloak-headless.keycloak.svc.cluster.local:8080/...` (in-cluster allowlist), its provider URL
and issuer are `https://keycloak.${DOMAIN_NAME}/realms/UA`, and its `fabric.storageOptions` is `{}`.

---

## 3. Triaged as false positives / not a defect (23)

Each is annotated in place with `# nosemgrep: <rule-id> — <reason>` (on the flagged line or the line
immediately above) and pinned by the zone test file.

| Findings | Why it is not a defect |
|---|---|
| 18, 19 (`external.py` LOAD / extension_directory) | `LOAD {ext}` reads a fixed internal `_EXTENSIONS` dict; the extension directory's single quotes are already doubled |
| 20, 21 (`policy.py` DDL / row-filter binder probe) | Column names are double-quote identifiers with the embedded quote doubled; the row filter **is** the binder-validation statement (operator-authored policy text, planning-only) |
| 22–29 (`AEGIS-SAST-015` hardcoded credential) | Every flagged literal is an env-var or HTTP-header **NAME** (`SQLHANDLER_MASK_HASH_SECRET`, `X-Auth-Request-Access-Token`, …) or a Kubernetes object name — the values are read from the environment or generated per run |
| 30 (`bench/ezpresto_vs_sqlhandler.py:777`) | `open(args.json_out, "w")` is the benchmark CLI's `--json-out` output path; bench/ is excluded from the image |
| 37 (ducklake catalog to ATTACH literal) | `build_attach_sql` doubles every single quote after the token append, so the catalog cannot terminate the literal; control characters are rejected at parse |
| 45 (`server.py:231` trusts request state) | Identity is re-derived from the presented credential on every call (`caller_from_scope`); the only request-state slots are written by the middleware **after** it matched a key, never from a header/query parameter; admin tools fail closed |
| 46, 47, 48, 52 (`tests/test_ducklake.py`) | Test fixtures interpolating a module-level `EXTDIR` constant into `SET`/`ATTACH`; tests are not in the image |
| 51, 59 (`tests/test_authz_audit_fixes.py`) | The shipped presigned-URL guard resolves hostnames and refuses private ranges by default; the finding targets the test's coverage, not the code |
| 55 (`engine.py:97` anonymous fallback) | Ratified contract: `None` means trusted internal caller (stdio/library path) and the server binds a real caller for every HTTP scope; anonymous resolves to the default group — pinned by `tests/test_preview_fastpath.py` |
| 57 (`policy.py` case-insensitive glob) | The deny-list match is case-insensitive on purpose: it over-hides (`PAYROLL` is hidden by `payroll`), never under-hides |

---

## 4. Accepted residual (1)

**42 — the SSO session cookie carries the raw, verified access token.** Real, and deliberately not
changed in this wave: the writer lives in `webui.py` and four assertions in `tests/test_sso_flow.py`
pin the raw-token design. Mitigations verified and left in place: HttpOnly always, `Secure` by default,
`SameSite=Lax`, lifetime capped by the token's own `exp`, cleared on logout, never logged, and the value
is now bounded to 16 KiB before verification. The follow-up (seal the cookie with a server-side key and
update those four assertions) is recorded in `documentation/DECISIONS.md`.

---

## 5. Verification

- Full suite: **1937 passed, 25 skipped, 0 failed** (`pytest tests -q`, 80 s) — the +135 tests are new
  security regressions across the four zone files: `tests/test_engine_sql_hygiene.py` (43),
  `tests/test_connector_sql_hygiene.py` (28), `tests/test_oidc_scan_fixes.py` (19),
  `tests/test_onelake_scan_fixes.py` (33).
  and `tests/test_review_followups_20261210.py` (12) for the two review-driven follow-ups described in section 7.
- `ruff check src` clean; the four new test files are ruff-clean on their own.
- Fail-before proofs, per zone (shadow package built from `.scratch/aegis-20261210/baseline/`):
  engine's negative control creates the injected table on the old shape and not on the new one;
  connectors' probe shows the old code serving `{'ssn': 'hash'}`, composing
  `(kind != 'secret') AND (1=1) OR (TRUE)`, appending `TrustServerCertificate=yes`, accepting
  `sslmode=disable` and accepting `/etc/passwd` as a sqlite path — all refused now; auth's probe prints
  7x INSECURE against the baseline modules and 7x SAFE against the current tree; tooling's probe shows
  `pwned: True` for the scan-era `os.system` form and `pwned: False` for the argv form.
- `helm lint helm` clean; lock consistency script
  (`.scratch/aegis-20261210/validate_locks.py`) asserts both manifests agree on version and sha256 set.
- Docs updated: `documentation/CONFIGURATION.md` (new/validated env rows and the transport policies) and
  `documentation/DECISIONS.md` (the decisions above, dated).
- Cross-validation: see section 7.

---

## 6. Hardlink mesh — action needed by the operator

The source repo is hardlinked into
`/home/andrew/Code/HPE/pcai-solutions/mcp-servers/sql-handler/` per `hardlink_config.json`. Editing
through the harness's file writers (atomic replace) **detaches** a file: the twin keeps the old inode
and silently diverges. After this wave the following are detached (the twin still holds pre-wave
content) and need the operator's linker run:

```
src/sqlhandler/engine.py   src/sqlhandler/policy.py    src/sqlhandler/external.py
src/sqlhandler/identity.py src/sqlhandler/oidc_sso.py  src/sqlhandler/oidc_identity.py
src/sqlhandler/server.py   requirements-deps.lock.txt
```

Everything else stayed linked (`hardlinker.py` 16 links; `onelake.py`, `bootstrap_admin.py`,
`secrets.example.yaml`, `documentation/CONFIGURATION.md`, `documentation/DECISIONS.md` 2 links each)
because those edits were written through the existing inode. `uv.lock` is in the linker's ignore list
and is not part of the mesh. Re-link with your own tool (`hardlink_config.json` currently has
`dry_run: true`, so pass `--run`); nothing under `pcai-solutions/` was touched from this session.

---

## 7. Cross-validation

Two independent reviewers were pointed at the diff and at the four implementer reports
(direction-matched: a factual-integrity reviewer for over-claims and false-positive claims, and an
execution-completeness reviewer that re-ran the suite, mutated fixes against the baseline shadow package
and re-checked scope). Reports: `.scratch/aegis-20261210/reports/review-factual.md` and
`.scratch/aegis-20261210/reports/review-exec.md`.

Two independent reviewers were pointed at the wave diff and at the four implementer reports,
direction-matched (a factual-integrity reviewer for over-claims and false-positive claims, and an
execution-completeness reviewer that re-ran the suite itself, re-ran the key assertions against the
pre-wave baseline shadow package, and re-checked scope and the hardlink mesh). Reports:
`.scratch/aegis-20261210/reports/review-factual.md` and
`.scratch/aegis-20261210/reports/review-exec.md`.

**Outcome: 0 P0, 2 P1, 8 P3. Both P1s were fixed in the tree before this report was written.**

- P1 (fixed) — sqlquote.py's docstring claimed SET cannot be parameterised on ANY DuckDB release.
  Only the setting NAME is unbindable; `SET x = ?` does bind on 1.5.5. The docstring now scopes the
  claim to the identifier position and says why the value is still escaped (the emitted SQL stays
  byte-identical across the `duckdb>=1.0.0` floor).
- P1 (fixed) — the attach TLS-downgrade docstring claimed no `params` pair "can ever" weaken TLS while
  the refusal map covered a fixed key list. The claim was narrowed AND the map extended:
  `sslmode=prefer`, falsy `ssl_verify` / `tls_verify` / `verify`, and `trust_server_certificate=yes`
  are now refused; postgres' own posture (libpq default `prefer`) is documented with the
  `verify-full` recommendation.
- P3 (fixed) — the `state_matches` nosemgrep annotation sat above the `def`, 16 lines from the
  compare; moved to the line above the constant-time compare.
- P3 (fixed) — DESCRIBE refused an already-double-quoted relation part, so an attached table whose
  name needs quoting could not be described. `quote_qualified` now passes a validated quoted part
  through and still refuses everything else.
- P3 (accepted) — two report citations were off by a few lines (`identity.py:841` vs `:855`); the
  evidence itself held, the substance is unchanged.
- P3 (accepted) — one of the execution reviewer's three full-suite runs showed a single failure in
  `tests/test_perf.py::test_block_cache_handler_scope_is_identity`, a load-sensitive perf test
  outside the wave's change set (16/16 standalone re-runs green). Recorded as a pre-existing flake,
  not a regression; see follow-up 6.
- P3 (accepted) — a cosmetic pre-existing User-Agent string in `_fetch_discovery`; untouched.

The reviewers' independent probes agree with the lead's on the load-bearing facts: the pre-wave code
executed the injected DDL, served unkeyed hash masks, followed the JWKS redirect and appended
`TrustServerCertificate=yes`; the shipped G2 in-cluster plain-http JWKS is still accepted and
test-pinned; the lock bump is internally consistent; no `nosemgrep` annotation hides a real defect;
the only files touched are the zone files.

---

## 8. Follow-ups (not defects in shipped code)

1. Seal the SSO session cookie (finding 42) — `webui.py` + `tests/test_sso_flow.py`.
2. `tests/test_ducklake.py` fixtures interpolate `EXTDIR` into `SET`/`ATTACH`; the constants are
   module-level, but `sqlquote.set_setting` would make the pattern uniform (findings 46–48, 52).
3. The lock bump was hash-verified against PyPI metadata but not installed here (no egress): the next
   image build is the end-to-end proof.
4. `con.register()` still receives `_safe_ident`'s quoted token, so an unmasked table whose name needs
   quotes (e.g. `order`) is unaddressable while the masked path works — pre-existing name plumbing, not
   injection; noted for the owner.
5. A re-scan of the deployed service is the outside confirmation; the scanner suppressions are
   `# nosemgrep` annotations, which opengrep (a semgrep fork) honours by default.
6. tests/test_perf.py::test_block_cache_handler_scope_is_identity flaked once under a parallel-load full-suite run (3 runs: 1 failure, 2 clean; 16/16 standalone green). Not wave-related - worth a look only if it recurs.
7. oidc_sso._fetch_discovery still sends a pre-existing "multimodal-rag" User-Agent (cosmetic, untouched by this wave).

