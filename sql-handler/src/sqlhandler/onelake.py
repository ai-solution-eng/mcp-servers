"""Direct access to a Microsoft Fabric OneLake lakehouse (Delta Lake).

This is the OneLake-flavoured DataProvider: it knows how to find Delta tables
over OneLake's ABFS endpoint and expose each as a pyarrow Dataset. All the
generic machinery (DuckDB SQL, caches, markdown rendering) lives in the shared
engine / server layer, so this module only contains OneLake-specific code.

OneLake specifics:
  * The ABFS account is the workspace GUID; the *container* is always
    onelake and the authority is onelake.dfs.fabric.microsoft.com.
    deltalake's Azure storage options handle the client-credentials
    exchange (service principal).
  * OneLake does not implement the ADLS Gen2 *blob* list API that
    pyarrow's AzureFileSystem uses, so table discovery goes over the
    **DFS REST API** (?resource=filesystem&recursive=false) instead.
  * Tables live one level under Tables in schema folders
    (Tables/workorder/work_order_header); list_tables returns a flat list
    keyed by <schema>/<table>.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .config import FabricConfig
from .provider import DataProvider, LakehouseError, TableInfo, _validate_snapshot_version

logger = logging.getLogger("sqlhandler.onelake")

_DELTA_LOG = "_delta_log"

# FABRIC_TENANT_ID is one path segment of the AAD token endpoint and
# FABRIC_AUTHORITY is the host every DFS request (and the storage bearer
# token) is sent to. Both are operator configuration — same trust as the
# credentials themselves — but they are validated as bare URL parts anyway:
# a stray '/', '?', '#' or '@' must never turn into another path, query or
# host on a request that carries the client secret (AEGIS-LLM-003) or the
# bearer token (AEGIS-LLM-005).
_TENANT_ID_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})")
_AUTHORITY_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?")

# Keys SQLHANDLER_ONELAKE_STORAGE_OPTIONS must NOT override: they own the
# endpoint and the service principal, so an operator JSON blob (or anything
# able to inject that env) cannot point the delta-rs client — and the SP
# credential it authenticates with — at another host (AEGIS-LLM-002).
_LOCKED_STORAGE_OPTION_KEYS = frozenset(
    {
        "account_name",
        "azure_tenant_id",
        "azure_client_id",
        "azure_client_secret",
        "dfs_endpoint",
        "blob_endpoint",
    }
)


def _scrub(text: str, *secrets: str) -> str:
    """Replace every secret occurrence in ``text`` with '***' (adls.py pattern).

    The SP secret is a legitimate member of the delta-rs storage-options dict —
    that dict IS the authentication mechanism — but it must never appear in an
    error string or a log line, and delta-rs/pyarrow errors can echo the
    options they were handed. Best-effort by design (a URL-encoded shape slips
    past a literal replace); the primary containment is that the secret never
    rides in a URI this module builds.
    """
    for secret in secrets:
        if secret and secret in text:
            text = text.replace(secret, "***")
    return text


# Schema directories are listed concurrently in list_tables (one DFS call
# each); cap the fan-out so a lake with hundreds of schemas doesn't open
# hundreds of simultaneous connections.
_SCHEMA_LIST_WORKERS = 8

# Refresh the cached DFS bearer token this many seconds before it expires
# (Entra client-credentials tokens for storage.azure.com live 1h by default).
_TOKEN_REFRESH_MARGIN = 300

# Token acquisition retries for transient failures (network blips, AAD 429/5xx).
_TOKEN_ATTEMPTS = 3
_TOKEN_RETRY_BASE_SLEEP = 0.5

# Upper bound on DFS list continuation pages per directory (safety guard).
# Raised from 5 (audit P2): a 5-page cap silently truncated any schema with
# >~5000 entries — list_tables returned a SHORT list and callers could not
# tell. The bound is now large enough to be unreachable in practice, and if
# it IS hit the truncation is LOUD: a warning is logged and the
# sqlhandler_onelake_listing_truncated_total metric is incremented.
_DFS_LIST_MAX_PAGES = 5000


class OneLakeProvider(DataProvider):
    """Fabric OneLake (ABFS, Delta Lake) backend."""

    kind = "onelake"

    def __init__(self, config: FabricConfig):
        """Wrap auth + dataset access for a single OneLake lake."""
        if not config.is_configured:
            raise LakehouseError(
                "Fabric/OneLake connection is not configured. Set "
                "FABRIC_TENANT_ID, FABRIC_CLIENT_ID, FABRIC_CLIENT_SECRET and "
                "either FABRIC_LAKEHOUSE_ABFSS_URL or "
                "FABRIC_WORKSPACE_ID + FABRIC_LAKEHOUSE_ID."
            )
        self.config = config
        # Fail fast on a config value that could rewrite the request target:
        # tenant_id is interpolated into the token-endpoint URL and
        # fabric_authority is the host every DFS call (and the bearer token)
        # goes to, so neither may carry path/query/host characters.
        if not _TENANT_ID_RE.fullmatch(config.tenant_id):
            raise LakehouseError(
                f"FABRIC_TENANT_ID {config.tenant_id!r} is not a GUID or tenant domain "
                "(allowed: letters, digits, '.', '-'; no '/', '?', '#', '@')"
            )
        if not _AUTHORITY_RE.fullmatch(config.fabric_authority):
            raise LakehouseError(
                f"FABRIC_AUTHORITY {config.fabric_authority!r} is not a bare hostname "
                "(allowed: 'host' or 'host:port' — no scheme, path or query)"
            )
        self._token: str | None = None
        self._token_expires_at: float = 0.0
        self._token_lock = threading.Lock()

    # ------------------------------------------------------------- auth
    def _dfs_access_token(self) -> str:
        """Return a non-expired storage-scoped bearer token for the DFS REST API.

        OneLake/Entra access tokens are short-lived (default 1h), so the cached
        token is refreshed before it lapses instead of being cached forever
        (a stale cached token is what makes every DFS call start failing with
        HTTP 401 after the first hour of pod uptime).
        """
        now = time.time()
        if self._token and self._token_expires_at > now + _TOKEN_REFRESH_MARGIN:
            return self._token
        # Serialize refreshes so a token that is about to lapse does not trigger
        # a stampede of AAD token requests from concurrent tool calls.
        with self._token_lock:
            now = time.time()
            if self._token and self._token_expires_at > now + _TOKEN_REFRESH_MARGIN:
                return self._token
            return self._acquire_token()

    def _acquire_token(self) -> str:
        """POST a fresh client-credentials token and cache it.

        Retries transient failures (network blips, AAD 429/5xx) with a short
        backoff. As a last resort, reuses a cached token that is still within
        its lifetime so a refresh hiccup does not take the lakehouse offline.
        """
        body = urllib.parse.urlencode(
            {
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "scope": "https://storage.azure.com/.default",
                "grant_type": "client_credentials",
            }
        ).encode()
        # tenant_id cannot rewrite the request target: __init__ validated it as
        # a GUID or tenant domain (no '/', '?', '#' or '@').
        req = urllib.request.Request(
            # nosemgrep: AEGIS-LLM-003 — tenant_id is GUID/domain-validated in __init__
            f"https://login.microsoftonline.com/{self.config.tenant_id}/oauth2/v2.0/token",
            data=body,
            method="POST",
        )
        last_err: Exception | None = None
        for attempt in range(_TOKEN_ATTEMPTS):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    payload = json.loads(resp.read())
                token = payload.get("access_token")
                if not token:
                    raise LakehouseError(
                        "No access_token in token response: "
                        f"{_scrub(str(payload), self.config.client_secret)}"
                    )
                self._token = token
                expires_in = int(payload.get("expires_in", 3600) or 3600)
                self._token_expires_at = time.time() + expires_in
                return token
            except urllib.error.HTTPError as exc:
                # Deterministic auth errors (4xx, except 429) are not retried;
                # throttling (429) and server errors (>=500) are transient.
                if exc.code < 500 and exc.code != 429:
                    raise LakehouseError(f"OneLake token acquisition failed: HTTP {exc.code}") from exc
                last_err = exc
            except Exception as exc:
                last_err = exc
            if attempt < _TOKEN_ATTEMPTS - 1:
                time.sleep(_TOKEN_RETRY_BASE_SLEEP * (attempt + 1))
        # A refresh failed but the previous token is still unexpired: keep
        # serving with it rather than failing every request.
        if self._token and self._token_expires_at > time.time():
            return self._token
        raise LakehouseError(
            f"OneLake token acquisition failed: {_scrub(str(last_err), self.config.client_secret)}"
        ) from last_err

    # ------------------------------------------------------------ addressing
    @property
    def _workspace(self) -> str:
        """The ABFS account = workspace GUID."""
        rest = self.config.abfss_tables_url.split("://", 1)[1]
        container_at, _, _ = rest.partition("/")
        account, _, _ = container_at.partition("@")
        return account

    @property
    def _lh_root(self) -> str:
        """In-account path of the lakehouse root (no leading slash)."""
        rest = self.config.abfss_tables_url.split("://", 1)[1]
        _, _, path = rest.partition("/")
        path = path.lstrip("/")
        if path.endswith("/Tables"):
            return path[: -len("/Tables")]
        return path

    @property
    def base_path(self) -> str:
        """In-account path of the lake Tables directory."""
        return f"{self._lh_root}/Tables"

    def table_uri(self, info: TableInfo) -> str:
        """Full ABFS URL to a Delta table folder."""
        return f"abfss://{self._workspace}@{self.config.fabric_authority}/{self._lh_root}/Tables/{info.path}"

    def check_version(self, info: TableInfo) -> int | None:
        """Latest Delta version from the table's _delta_log (one DFS list).

        Cheap enough to run on every cached-dataset reuse, so a Delta table
        picks up a new ETL commit without waiting out the dataset cache TTL.
        Returns None when the listing fails (engine falls back to TTL).
        """
        if info.format != "delta":
            return None
        try:
            entries = self._dfs_list(f"{self._lh_root}/Tables/{info.path}/_delta_log")
        except Exception:
            return None
        # No numeric log file seen -> None, NOT 0 (audit P2): seeding
        # versions=[0] made "no _delta_log listing" indistinguishable from
        # "table at version 0", so a stale cache token could pin a table that
        # has no log at all. None tells the engine to fall back to TTL.
        versions: list[int] = []
        for entry in entries:
            name = entry.get("name", "").rstrip("/").split("/")[-1]
            stem = name.split(".", 1)[0]
            if stem.isdigit():
                versions.append(int(stem))
        return max(versions) if versions else None

    def check_connection(self) -> str | None:
        """Cheap readiness check: acquire token and list the Tables root."""
        try:
            self._dfs_list(self.base_path)
            return None
        except Exception as exc:
            return str(exc)

    # -------------------------------------------------------------- metadata
    def _dfs_list(self, path: str) -> list[dict]:
        """List a directory via the DFS REST API (OneLake-compatible).

        Follows OneLake's pagination tokens so a large directory is never
        truncated, and refreshes a rejected bearer token (HTTP 401) once
        before surfacing an error.
        """
        # The path comes from lake listings (schema/table folder names), so it
        # is NOT trusted: percent-encode it so a directory named
        # 'x?resource=blob' or 'x#frag' cannot rewrite this request's query.
        base = f"https://{self.config.fabric_authority}/{self._workspace}"
        # nosemgrep: AEGIS-LLM-004 — path is percent-encoded on this line
        url = f"{base}/{urllib.parse.quote(path, safe='/')}?recursive=false&resource=filesystem"
        paths: list[dict] = []
        continuation: str | None = None
        refreshed_auth = False
        for _ in range(_DFS_LIST_MAX_PAGES):
            token = self._dfs_access_token()
            full_url = url
            if continuation:
                full_url += f"&continuation={urllib.parse.quote(continuation)}"
            # The bearer token only ever goes to FABRIC_AUTHORITY: operator
            # config (same trust as the credential itself) validated as a bare
            # hostname in __init__, never caller- or lake-derived.
            # nosemgrep: AEGIS-LLM-005 — host is validated operator config
            req = urllib.request.Request(full_url, headers={"Authorization": f"Bearer {token}"})
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    payload = json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and not refreshed_auth:
                    refreshed_auth = True
                    self._token = None
                    self._token_expires_at = 0.0
                    continue
                raise LakehouseError(f"DFS list of {path} failed: HTTP {exc.code}") from exc
            except Exception as exc:
                raise LakehouseError(
                    f"DFS list of {path} failed: {_scrub(str(exc), self.config.client_secret)}"
                ) from exc
            paths.extend(payload.get("paths", []))
            continuation = payload.get("continuation")
            if not continuation:
                return paths
        # The page bound was hit: NEVER return a silently truncated list.
        # Log a warning and bump the truncation counter, then raise — callers
        # must see the failure, not a short table list that looks complete.
        logger.warning(
            "DFS list of %s hit the %d-page continuation bound — listing TRUNCATED; "
            "raising instead of returning a partial result",
            path,
            _DFS_LIST_MAX_PAGES,
        )
        try:
            from .observability import metrics as _metrics

            _metrics.onelake_listing_truncated.inc(path)
        except Exception:  # metrics must never break the error path
            pass
        raise LakehouseError(
            f"DFS list of {path} failed: exceeded {_DFS_LIST_MAX_PAGES} continuation pages "
            "(listing truncated — widen the prefix or raise _DFS_LIST_MAX_PAGES)"
        )

    def list_tables(self) -> list[TableInfo]:
        """List the Delta tables under the lake Tables dir.

        OneLake doesn't support blob-style listing, so we enumerate via the
        DFS REST API: Tables -> schema dirs -> table dirs. Schema listings run
        concurrently (one HTTPS round-trip per schema is the bulk of the
        latency on lakes with many schemas).
        """
        tables_root = self.base_path
        try:
            schema_entries = self._dfs_list(tables_root)
        except LakehouseError as exc:
            raise LakehouseError(f"Failed to list tables at {tables_root}: {exc}") from exc

        schemas = [
            entry.get("name", "").rstrip("/").split("/")[-1]
            for entry in schema_entries
            if entry.get("isDirectory") == "true"
            and entry.get("name", "").rstrip("/").split("/")[-1]
            and not entry.get("name", "").rstrip("/").split("/")[-1].startswith(".")
        ]

        def _list_schema(schema: str) -> list[TableInfo]:
            try:
                table_entries = self._dfs_list(f"{tables_root}/{schema}")
            except LakehouseError:
                return []
            return [
                TableInfo(name=name, schema=schema, format="delta")
                for te in table_entries
                if (name := te.get("name", "").rstrip("/").split("/")[-1])
                and te.get("isDirectory") == "true"
                and name != _DELTA_LOG
                and not name.startswith(".")
            ]

        infos: list[TableInfo] = []
        with ThreadPoolExecutor(max_workers=min(_SCHEMA_LIST_WORKERS, max(len(schemas), 1))) as pool:
            for batch in pool.map(_list_schema, schemas):
                infos.extend(batch)

        infos.sort(key=lambda ti: ti.path)
        return infos

    # ----------------------------------------------------------- data access
    def _open_delta(self, info: TableInfo, version: int | None = None):
        """Open a deltalake DeltaTable handle (optionally a past version)."""
        from deltalake import DeltaTable as DeltaTableCls

        uri = self.table_uri(info)
        try:
            if version is None:
                return DeltaTableCls(uri, storage_options=self._storage_options())
            return DeltaTableCls(uri, version=version, storage_options=self._storage_options())
        except Exception as exc:
            # Never echo the SP secret: delta-rs/pyarrow errors can quote the
            # storage options they were handed.
            raise LakehouseError(
                f"Could not open Delta table {info.path!r}: {_scrub(str(exc), self.config.client_secret)}"
            ) from exc

    def _storage_options(self) -> dict:
        """Storage options for deltalake (OneLake account + SP creds).

        ``SQLHANDLER_ONELAKE_STORAGE_OPTIONS`` (a JSON object) is merged on
        top, so operators can tune the delta-rs object-client (retries,
        timeouts, connection behavior) without code changes. It may NOT
        override the credential/endpoint keys (``_LOCKED_STORAGE_OPTION_KEYS``):
        those are owned by FABRIC_* config, so an env override cannot redirect
        data reads — and the SP credential — at another host. Malformed JSON
        is an operator config error and fails loudly (same philosophy as
        ATTACH).
        """
        options = {
            "account_name": "onelake",
            "azure_tenant_id": self.config.tenant_id,
            "azure_client_id": self.config.client_id,
            # delta-rs authenticates the service principal from this dict (that
            # IS the auth mechanism); it is never logged, and every error text
            # that could quote the options is scrubbed by _scrub above.
            # nosemgrep: AEGIS-LLM-001 — required by delta-rs; never logged, scrub-on-error
            "azure_client_secret": self.config.client_secret,
            "dfs_endpoint": self.config.fabric_authority,
            "blob_endpoint": self.config.fabric_authority.replace("dfs", "blob"),
        }
        raw = os.environ.get("SQLHANDLER_ONELAKE_STORAGE_OPTIONS", "").strip()
        if raw:
            try:
                extra = json.loads(raw)
                if not isinstance(extra, dict):
                    raise ValueError("must be a JSON object")  # noqa: TRY004
            except Exception as exc:
                raise LakehouseError(
                    "SQLHANDLER_ONELAKE_STORAGE_OPTIONS is not valid JSON options: "
                    f"{_scrub(str(exc), self.config.client_secret)}"
                ) from exc
            locked = sorted(_LOCKED_STORAGE_OPTION_KEYS & set(extra))
            if locked:
                raise LakehouseError(
                    "SQLHANDLER_ONELAKE_STORAGE_OPTIONS may not override "
                    f"{', '.join(locked)}; credentials and endpoints come from "
                    "FABRIC_* configuration only"
                )
            # nosemgrep: AEGIS-LLM-002 — credential/endpoint keys are refused above
            options.update(extra)
        return options

    def open_dataset(self, info: TableInfo, version: int | None = None):
        """Open the Delta table as a pyarrow Dataset (cached by the engine).

        ``version`` pins a historical Delta snapshot for time travel.

        When the disk block cache is enabled (``SQLHANDLER_BLOCK_CACHE=1``)
        the delta DATA-file reads are routed through it (see
        :meth:`_delta_data_fs`); with the cache off the dataset is built
        exactly as before, entirely inside delta-rs.
        """
        if version is not None:
            _validate_snapshot_version(version, "Delta")
            dt = self._open_delta(info, version=int(version))
        else:
            dt = self._open_delta(info)
        try:
            fs = self._delta_data_fs(dt, info, version)
            if fs is None:
                return dt.to_pyarrow_dataset()
            return dt.to_pyarrow_dataset(filesystem=fs)
        except Exception as exc:
            raise LakehouseError(
                f"Could not open Delta dataset {info.path!r}: {_scrub(str(exc), self.config.client_secret)}"
            ) from exc

    def _delta_data_fs(self, dt, info: TableInfo, version: int | None):
        """The block-cache-wrapped filesystem for Delta data-file reads, or None.

        ``DeltaTable.to_pyarrow_dataset()`` does its data IO inside delta-rs's
        own object-store client, which bypassed ``maybe_block_cache``
        entirely — OneLake scans never cached bytes (audit finding). When the
        block cache is ON this rebuilds the SAME handler delta-rs would build
        internally (``DeltaStorageHandler`` over the table URI with this
        provider's storage options, seeded with the snapshot's file sizes
        from the delta log), wraps it in the disk block cache, and hands it
        back so parquet footers/column chunks are fetched once and re-served
        from pod-local disk. Delta-log/checkpoint IO stays inside delta-rs
        either way (small, and already cached by the engine's dataset
        handles). Returns None — leaving delta-rs's built-in path in place —
        when the cache is disabled or anything fails: the cache is an
        accelerator, never a dependency.

        Snapshot consistency: block keys are scoped by the Delta snapshot
        version, mirroring the engine result cache's base-snapshot keying.
        Delta data files are immutable per the protocol (so path+size alone
        is already snapshot-safe), and the engine re-opens the dataset when
        ``check_version`` sees a new ETL commit; the scope additionally
        guarantees that a re-open at a different snapshot — a new commit or
        a time-travel read — can never be served another snapshot's cached
        bytes even if a backend rewrote a path in place.
        """
        from .blockcache import block_cache_enabled, maybe_block_cache

        if not block_cache_enabled():
            return None
        try:
            import pyarrow.fs as pafs
            from deltalake.fs import DeltaStorageHandler

            handler = DeltaStorageHandler(
                self.table_uri(info),
                options=self._storage_options(),
                known_sizes=self._delta_file_sizes(dt),
            )
            snapshot = int(version) if version is not None else int(dt.version())
            return maybe_block_cache(
                pafs.PyFileSystem(handler),
                purpose=f"onelake:{info.path}",
                scope=f"delta-v{snapshot}",
            )
        except Exception as exc:
            # No exc_info: the traceback would re-print an unscrubbed message.
            logger.warning(
                "OneLake block-cache wrap failed; reading uncached: %s",
                _scrub(str(exc), self.config.client_secret),
            )
            return None

    @staticmethod
    def _delta_file_sizes(dt) -> dict[str, int] | None:
        """Relative data-file path -> size, from the snapshot's add actions.

        The delta log already carries every file's size, so seeding the
        handler with it (exactly what delta-rs does internally) saves one
        HEAD request per file per open. Returns None when the stats cannot
        be read and the cache falls back to stat()-per-file behavior.
        """
        try:
            import pyarrow as pa

            adds = pa.table(dt.get_add_actions(flatten=True))
            return dict(zip(adds.column("path").to_pylist(), adds.column("size_bytes").to_pylist()))
        except Exception:
            return None
