"""SQLhandler MCP server - direct SQL access to columnar data, backend-agnostic.

Instead of round-tripping rows through the EzPresto/PrestoDB JDBC bridge, the
server exposes each table as a pyarrow Dataset and executes SQL with DuckDB
over it, pushing predicates and column projection down to the Parquet/Delta scan.

Backends are pluggable via SQLHANDLER_BACKEND:
  * onelake (default) - Microsoft Fabric OneLake (Delta Lake over ABFS)
  * s3 / minio        - S3-compatible object storage (Parquet files)
  * iceberg           - Apache Iceberg through a REST/SQL catalog

Transport
---------
The server is built on the LOW-LEVEL MCP 2.0 Server (mcp.server.lowlevel.Server),
which speaks the interoperable streamable-http protocol including the standard
initialize handshake. Any MCP client (DSH assistants, the official Python/TS
SDKs, MCP Inspector, Codex, Claude Code, etc.) can connect. The higher-level
MCPServer shipped in mcp>=2.0.0 only implements the newer stateless
per-request protocol and rejects the initialize handshake, which blocks
standard tools; we deliberately avoid that class here.

Tools exposed:
  * list_tables        - enumerate the tables in the configured source
  * search_tables      - keyword search over names/columns/catalog descriptions
  * describe_table     - inspect columns/types of a table
  * profile_table      - column-level statistics (min/max, null %, distinct,
                         quantiles) so agents write correct filters first try
  * run_sql            - execute SQL via DuckDB (aggregations etc.); output
                         as markdown, JSON or CSV
  * scan_table         - pull rows via pyarrow with column projection + limit
"""

from __future__ import annotations

import argparse
import asyncio
import errno
import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    TextContent,
    Tool,
    ToolAnnotations,
)
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import JSONResponse, Response

from . import __version__, mcp_resources, observability, webui
from . import admin_keys as _admin_keys
from . import errors as _errors
from . import identity as _identity
from . import jobs as _jobs
from . import limits as _limits
from . import policy as _policy
from . import saved as _saved
from . import writes as _writes
from .config import (
    load_backend_config,
    load_cache_config,
    load_compression_config,
    load_dotenv,
    load_source_providers,
)
from .engine import SqlEngine, _max_rows, reset_current_caller, set_current_caller
from .jobs import JobError
from .provider import make_provider
from .sqlguard import assert_mcp_readonly, mcp_readonly_enabled
from .webui import register_ui

logger = logging.getLogger("sqlhandler")

# --------------------------------------------------------------------------
# MCP server (standard MCP, interoperable initialize handshake)
# --------------------------------------------------------------------------


def _listed_tools() -> list[Tool]:
    """tools/list payloads with the env-dependent readOnly hints applied live.

    Two opt-outs make a "read-only" tool able to write (P1-8, 2026-11-12
    audit), so the hint follows BOTH, per listing:

    * run_sql — MCP_READONLY=0 admits DDL/DML, and the write tier
      (SQLHANDLER_WRITES_ENABLED) admits ONE classified scratch write;
    * query_saved — the stored SQL is re-guarded only while
      SQLHANDLER_MCP_READONLY is on, so with it off a saved DDL template runs;
    * query_submit — the D2 opt-out applies at SUBMIT time too (jobs.py),
      so with MCP_READONLY=0 a DDL job can be submitted.

    Every other tool's annotations are static and env-independent.
    """
    run_sql_read_only = mcp_readonly_enabled() and not _writes.writes_enabled()
    saved_read_only = mcp_readonly_enabled()
    submit_read_only = mcp_readonly_enabled()
    if run_sql_read_only and saved_read_only and submit_read_only:
        return _TOOLS  # the default posture: every static hint is already honest
    out: list[Tool] = []
    for t in _TOOLS:
        if t.name == "run_sql":
            ann = _tool_annotations(
                read_only=run_sql_read_only, destructive=False, idempotent=True, open_world=True
            )
        elif t.name == "query_saved":
            ann = _tool_annotations(
                read_only=saved_read_only, destructive=False, idempotent=True, open_world=True
            )
        elif t.name == "query_submit":
            ann = _tool_annotations(
                read_only=submit_read_only, destructive=False, idempotent=False, open_world=True
            )
        else:
            out.append(t)
            continue
        out.append(t.model_copy(update={"annotations": ann}))
    return out


async def _handle_list_tools(ctx, params) -> ListToolsResult:
    """Return tools/list results (wired onto the low-level Server below)."""
    return ListToolsResult(tools=_listed_tools())


def mcp_tool_specs() -> list[dict]:
    """The registered tools as plain dicts: [{name, description, inputSchema}].

    The WEB UI's Inspector tab (webui.py ``/api/inspector/*``) serves this so
    the browser sees the exact tool surface an MCP client's tools/list sees -
    one source of truth (_TOOLS), no second table to drift. Re-derived per
    call (a Tool is a pydantic model; a couple dozen items is cheap) so test
    monkeypatching is reflected too. Tools only - resources/prompts stay out
    of scope, the same boundary an MCP client's tools/list draws.
    """
    return [{"name": t.name, "description": t.description or "", "inputSchema": t.input_schema} for t in _TOOLS]


def _required_args(name: str) -> tuple[str, ...]:
    """The required argument names a tool's ADVERTISED input schema declares.

    tools/list (``_TOOLS``) is the single source of truth - every MCP client
    builds its calls from that schema, so validating the dispatch against the
    same declaration keeps the advertised contract and the enforced contract
    byte-identical by construction (no second table to drift).
    """
    for tool in _TOOLS:
        if tool.name == name:
            return tuple(tool.input_schema.get("required") or ())
    return ()


def _param_invalid(name: str, args: dict) -> tuple[str, list[str]] | None:
    """(message, fix_hints) when REQUIRED advertised args are absent, else None.

    Closes the silent-coercion gap: dispatch reads every argument with
    ``args.get(key, "")``-style defaults, so a call that mis-keys a required
    argument (e.g. ``run_sql {"query": ...}`` from a stale client manifest)
    used to arrive as an empty string and surface as a MASKED downstream
    error. The check runs BEFORE the dispatch body, only when a required key
    is missing entirely, and names the expected shape.
    """
    required = _required_args(name)
    missing = [key for key in required if key not in args]
    if not missing:
        return None
    sent = sorted(args)
    received = ", ".join(sent) or "none"
    expected = ", ".join(f"{k!r}" for k in required)
    message = (
        f"Missing required argument(s) {missing} for tool {name!r} "
        f"(sent: {received}; the advertised schema requires: {expected})."
    )
    hints = [
        f"Call {name} with "
        + json.dumps({k: "<value>" for k in required})
        + " - the tools/list schema is the contract."
    ]
    if sent:
        hints.append(
            f"Sent key(s) [{received}] - did you mean to name it/them {expected}? "
            "Rename the argument(s) to match the advertised schema."
        )
    return message, hints


class _ToolError(str):
    """A tool-function FAILURE return: byte-identical text, marked type.

    The tools/call contract wants isError=true when a tool fails, but every
    tool catches internally and returns an error STRING. Returning that text
    as this subclass keeps it identical for every str consumer while letting
    _dispatch_tool derive the flag (P1-7, 2026-11-12 audit)."""


def _ok(text: str) -> tuple[str, bool]:
    """The success-shape return: a _ToolError marker decides the flag."""
    if isinstance(text, _ToolError):
        return str(text), True
    return text, False


def _dispatch_tool(name: str, args: dict, request=None) -> tuple[str, bool]:
    """Run one tool synchronously; returns (text, is_error).

    Kept as a plain function so the async handler can offload it to a worker
    thread (asyncio.to_thread) and keep the event loop responsive for other
    sessions and health checks while a long scan is running.

    ``request`` is the transport's HTTP request when the tool call arrived
    over streamable-http (None over stdio) — the saved-query write tools use
    it to verify the caller's credential per call (mutation gate).
    """
    invalid = _param_invalid(name, args)
    if invalid:
        message, hints = invalid
        return message + _errors.structured(_errors.E_PARAM_INVALID, hints), True
    # Identity is RE-DERIVED here from the presented credential
    # (caller_from_request_state → caller_from_scope re-verifies the key/JWT/
    # cookie on THIS call); the only scope["state"] slots read are populated
    # by the key middleware after a match, and admin tools fail closed through
    # _admin_gate (an anonymous caller is never admin).
    # nosemgrep: AEGIS-LLM-006 - identity re-derived from the credential, never read from request state
    caller = _identity.caller_from_request_state(request)
    try:
        if name == "admin_grants":
            return _ok(admin_grants(caller=caller))
        elif name == "admin_policy_set":
            doc = args.get("policy")
            if not isinstance(doc, str):
                return (
                    "Error setting policy: 'policy' must be the FULL policy document as a JSON string"
                    + _errors.structured(
                        _errors.E_PARAM_INVALID,
                        ['Call admin_policy_set with {"policy": "{...}"} - the whole document, JSON-encoded.'],
                    ),
                    True,
                )
            return _ok(admin_policy_set(doc, caller=caller))
        elif name == "admin_key_mint":
            label = args.get("label")
            if label is not None and not isinstance(label, str):
                return _errors.enrich("Error minting key: label must be a string."), True
            assign = args.get("assign")
            if assign is not None and not isinstance(assign, list):
                return _errors.enrich("Error minting key: assign must be a list of glob strings."), True
            return _ok(admin_key_mint(label, assign, caller=caller))
        elif name == "admin_key_revoke":
            return _ok(admin_key_revoke(str(args.get("fp", "")), caller=caller))
        elif name == "ask_data":
            execute = args.get("execute")
            if execute is not None and not isinstance(execute, bool):
                return _errors.enrich("Error planning question: execute must be a boolean."), True
            return _ok(ask_data(str(args.get("question", "")), execute=bool(execute), caller=caller))
        elif name == "explain_query":
            params = args.get("params")
            if params is not None and not isinstance(params, (dict, list)):
                return _errors.enrich(
                    "Error explaining query: params must be an object (named $placeholders) or an array (positional ?)."
                ), True
            include_plan = args.get("include_plan")
            if include_plan is not None and not isinstance(include_plan, bool):
                return _errors.enrich("Error explaining query: include_plan must be a boolean."), True
            return _ok(explain_query(
                str(args.get("sql", "")),
                params,
                args.get("version_as_of"),
                bool(include_plan),
                caller=caller,
            ))
        elif name == "sample_rows":
            raw_limit = args.get("limit")
            limit = int(raw_limit) if raw_limit is not None else 20
            return _ok(sample_rows(str(args.get("table", "")), limit, args.get("columns"), caller=caller))
        elif name == "whoami":
            return _ok(whoami(caller=caller))
        elif name == "list_tables":
            return _ok(list_tables(caller=caller))
        elif name == "describe_table":
            return _ok(describe_table(str(args.get("table", "")), caller=caller))
        elif name == "profile_table":
            cols = args.get("columns")
            col_list = [c.strip() for c in str(cols).split(",") if c.strip()] if cols else None
            return _ok(profile_table(str(args.get("table", "")), col_list, caller=caller))
        elif name == "search_tables":
            return _ok(search_tables(str(args.get("query", "")), caller=caller))
        elif name == "run_sql":
            params = args.get("params")
            if params is not None and not isinstance(params, (dict, list)):
                return "Error running SQL: params must be an object or an array.", True
            return _ok(run_sql(
                str(args.get("sql", "")),
                args.get("limit"),
                args.get("output_format") or "markdown",
                params,
                args.get("version_as_of"),
                offset=args.get("offset", 0),
                caller=caller,
            ))
        elif name == "scan_table":
            # An explicit limit of 0 is honored (empty result); only a
            # missing limit defaults to 100. A negative limit resolves to
            # the SQLHANDLER_MAX_ROWS cap inside scan_table (decision D4).
            raw_limit = args.get("limit")
            limit = int(raw_limit) if raw_limit is not None else 100
            return _ok(scan_table(
                str(args.get("table", "")),
                args.get("columns"),
                limit,
                args.get("output_format") or "markdown",
                args.get("version_as_of"),
                offset=args.get("offset", 0),
                caller=caller,
            ))
        elif name == "column_stats":
            raw_top = args.get("top_n")
            top_n = int(raw_top) if raw_top is not None else 5
            return _ok(column_stats(str(args.get("table", "")), str(args.get("column", "")), top_n, caller=caller))
        elif name == "query_submit":
            params = args.get("params")
            if params is not None and not isinstance(params, (dict, list)):
                return "Error submitting query job: params must be an object or an array.", True
            return _ok(query_submit(
                str(args.get("sql", "")),
                args.get("limit"),
                params,
                args.get("version_as_of"),
                caller=caller,
            ))
        elif name == "query_status":
            return _ok(query_status(str(args.get("job_id", "")), caller=caller))
        elif name == "query_result":
            return _ok(query_result(
                str(args.get("job_id", "")),
                args.get("output_format") or "markdown",
                caller=caller,
            ))
        elif name == "query_cancel":
            return _ok(query_cancel(str(args.get("job_id", "")), caller=caller))
        elif name == "query_save":
            return _ok(query_save(
                args.get("name"),
                str(args.get("sql", "")),
                args.get("params"),
                args.get("description"),
                request,
                caller=caller,
            ))
        elif name == "query_list":
            return _ok(query_list(caller=caller))
        elif name == "query_delete":
            return _ok(query_delete(args.get("name"), request, caller=caller))
        elif name == "query_saved":
            params = args.get("params")
            if params is not None and not isinstance(params, (dict, list)):
                return "Error running saved query: params must be an object or an array.", True
            return _ok(query_saved(
                str(args.get("name", "")),
                params,
                args.get("limit"),
                args.get("output_format") or "markdown",
                args.get("version_as_of"),
                offset=args.get("offset", 0),
                caller=caller,
            ))
        return f"Unknown tool: {name}", True
    except Exception as exc:
        # The dispatch-level catch: the human message stays primary, the
        # structured code/fix_hints tail is appended when enabled (best-effort
        # - enrichment failures degrade to the plain message).
        return _errors.enrich(str(exc)), True


async def _handle_call_tool(ctx, params: CallToolRequestParams) -> CallToolResult:
    """Serve tools/call, dispatching to the underlying tool functions."""
    # The transport's HTTP request (None over stdio) rides the request
    # context; tools that mutate configuration (saved queries) verify the
    # caller's credential per call with it.
    text, is_error = await asyncio.to_thread(
        _dispatch_tool, params.name, params.arguments or {}, getattr(ctx, "request", None)
    )
    # Last-resort result budget (SQLHANDLER_MAX_RESULT_BYTES): the row-returning
    # tools paginate at render time; this bounds EVERY other tool result too
    # (a lake with tens of thousands of tables makes list_tables enormous). It
    # truncates at a line boundary and appends the same deterministic marker,
    # so no tool result can blow the caller's context.
    text = _limits.cap_tool_text(text, params.name)
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        is_error=is_error,
    )


def _tool_annotations(
    *,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
) -> ToolAnnotations:
    """Build one tool's MCP annotations — declared honestly, on EVERY tool.

    Clients that predate (or pessimistically default) the 2026 hints treat an
    ABSENT `destructiveHint` as "may be destructive", which presents a plain
    SELECT as a dangerous operation. So every tool declares all four hints:

    * `readOnly` — the tool does not modify its environment. A SELECT-shaped
      tool (run_sql under the default read-only guard, query_submit, the
      catalog readers) is read-only; `query_save`/`query_delete` and the admin
      twins are not. run_sql's hint describes its DEFAULT posture: an operator
      who sets `SQLHANDLER_MCP_READONLY=0` opted into DDL.
    * `destructive` — the tool may destroy/overwrite state a caller cares
      about (policy replacement, key revocation, saved-query deletion).
      Additive/state-creating calls are NOT destructive.
    * `idempotent` — repeating the identical call has no further effect.
      Minting a key, submitting a job, saving a query (it bumps updated_at) and
      fetching a job result ONCE are not idempotent.
    * `openWorld` — the tool reaches outside this process (the lake, an
      attached database) rather than serving only in-process state.
    """
    return ToolAnnotations(
        read_only_hint=read_only,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=open_world,
    )


_TOOLS = [
    Tool(
        name="whoami",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
        description=(
            "The caller's own identity + their own per-table ACL view. Returns the "
            "resolved Caller (audit-safe shape: class/subject/key_fp — never a raw "
            "key), which ladder rung resolved it (via), whether the identity-required "
            "gate is on, and ONE entry per table showing visible/row_filter/"
            "masked_columns/hidden for THIS caller. Use it to answer 'who am I here "
            "and why is a table hidden/masked' — never to see another user's view."
        ),
        input_schema={"type": "object", "properties": {}},
    ),
    Tool(
        name="admin_grants",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
        description=(
            "The whole grants view (admin-gated): the designated admins, the raw datasets "
            "document, policy_text (the WHOLE authored policy as YAML), the assignments map, "
            "the blocked globs, the group names, the policy hash, and every key (minted: full "
            "entry; Secret keys: fingerprint-only, source 'secret', not removable). "
            "Check whoami first - an authenticated key that is not designated gets this refusal."
        ),
        input_schema={"type": "object", "properties": {}},
    ),
    Tool(
        name="admin_policy_set",
        annotations=_tool_annotations(read_only=False, destructive=True, idempotent=True, open_world=False),
        description=(
            "Replace the policy document (admin-gated). Pass the FULL document as a JSON or "
            "YAML string. Validated first: an invalid document is refused with the loader's "
            "message and the previous policy stays enforcing; a valid one is written "
            "atomically and hot-reloads. Returns the new policy hash."
        ),
        input_schema={
            "type": "object",
            "properties": {"policy": {"type": "string", "description": "The FULL policy document, JSON or YAML."}},
            "required": ["policy"],
        },
    ),
    Tool(
        name="admin_key_mint",
        annotations=_tool_annotations(read_only=False, destructive=False, idempotent=False, open_world=False),
        description=(
            "Mint one API key (admin-gated). The raw key is returned ONCE in this response - "
            "store it now; the server keeps only the fingerprint. 'assign' is the optional list "
            "of dataset globs bound into the policy's datasets.assignments (omitted = ['*'])."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "label": {"type": "string", "description": "Human-readable label for the key."},
                "assign": {"type": "array", "items": {"type": "string"}, "description": "Dataset globs to grant."},
            },
        },
    ),
    Tool(
        name="admin_key_revoke",
        annotations=_tool_annotations(read_only=False, destructive=True, idempotent=True, open_world=False),
        description=(
            "Revoke one minted key by fingerprint (admin-gated). Removes the store entry AND its "
            "policy assignment. Secret-managed fingerprints are refused (409) - rotate those via "
            "kubectl; an unknown fingerprint is a 404-shaped error."
        ),
        input_schema={
            "type": "object",
            "properties": {"fp": {"type": "string", "description": "The key fingerprint (sha256:<12hex>)."}},
            "required": ["fp"],
        },
    ),
    Tool(
        name="list_tables",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "List the tables available in the configured data source, plus a live "
            "inventory of any attached (read-only) external databases."
        ),
        input_schema={"type": "object", "properties": {}},
    ),
    Tool(
        name="describe_table",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description="Return column names, types, and the canonical URI for a table.",
        input_schema={
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": (
                        'Table name; use "schema/name" when the source uses schemas, '
                        'or "<db-alias>.<schema>.<table>" for an attached database.'
                    ),
                }
            },
            "required": ["table"],
        },
    ),
    Tool(
        name="profile_table",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Column-level statistics for a table: min/max, approx distinct count, "
            "null %, avg/std and q25/q50/q75 quantiles, plus the total row count. "
            "Use it before writing filters/aggregations to pick the right columns, "
            "value ranges and predicates on the first try instead of guessing."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": (
                        'Table name; use "schema/name" when the source uses schemas, '
                        'or "<db-alias>.<schema>.<table>" for an attached database.'
                    ),
                },
                "columns": {
                    "type": "string",
                    "description": "Optional comma-separated subset of columns to profile (default: all).",
                },
            },
            "required": ["table"],
        },
    ),
    Tool(
        name="search_tables",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Find tables by keyword: matches table names, columns and catalog "
            "descriptions, ranked best-first (exact/substring terms, then fuzzy "
            "near-miss names for typos). Use when the table list is long or you "
            "don't know which table holds what."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Keywords to look for (e.g. 'work order amount')."},
            },
            "required": ["query"],
        },
    ),
    Tool(
        name="run_sql",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Execute a read-only SQL query against the source tables and return results. "
            "Tables are referenced by folder name (e.g. work_order_header, or schema/name); "
            "attached external databases (read-only) are referenced as "
            "<db-alias>.<schema>.<table> and can be joined with lake tables in the same "
            "query. Aggregations, filters, and joins are pushed into the scan. "
            "SELECT-only: DDL/DML (INSERT, CREATE, ATTACH, COPY, ...) are rejected "
            "unless the operator set SQLHANDLER_MCP_READONLY=0. This tool is NOT "
            "read-only when SQLHANDLER_MCP_READONLY=0 (DDL/DML allowed) or the "
            "write tier is enabled (SQLHANDLER_WRITES_ENABLED: ONE classified "
            "scratch write — CTAS/INSERT/COPY INTO under the allowlisted scratch "
            "root — is admitted)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": (
                        "The SQL SELECT to run against the source tables. Read-only "
                        "by default (SQLHANDLER_MCP_READONLY); attached databases "
                        "are always read-only: writes against their catalogs fail."
                    ),
                },
                "limit": {
                    "type": "integer",
                    "description": (
                        "Optional max number of rows to return. Default: capped by SQLHANDLER_MAX_ROWS (1000)."
                    ),
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "Optional continuation offset (rows to skip). A truncated result's "
                        "marker names the exact next offset — pass it here to page the same "
                        "result without re-scanning the earlier rows."
                    ),
                },
                "output_format": {
                    "type": "string",
                    "enum": ["markdown", "json", "csv"],
                    "description": (
                        "Result rendering: markdown (default, human/LLM friendly), "
                        "json ({columns, rows} — compact, machine-parseable) or csv."
                    ),
                },
                "params": {
                    "description": (
                        "Optional bind parameters: an object for named $placeholders "
                        '(e.g. {"status": "open"}) or an array for positional ?. '
                        "Keeps reusable query templates injection-safe."
                    ),
                },
                "version_as_of": {
                    "type": "integer",
                    "description": (
                        "Optional historical snapshot for time travel: a Delta snapshot "
                        "version (nfs/onelake backends) or Iceberg snapshot id. Applies "
                        "to every versionable table the query touches."
                    ),
                },
            },
            "required": ["sql"],
        },
    ),
    Tool(
        name="scan_table",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Fetch rows/columns from a table via pyarrow (columnar). Prefer run_sql "
            "when filters or aggregations can be pushed into the scan; use this to "
            "sample raw columns or feed a programmatic caller without writing SQL."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": 'Table name; use "schema/name" when the source uses schemas.',
                },
                "columns": {
                    "type": "string",
                    "description": "Optional comma-separated list of columns to project.",
                },
                "limit": {
                    "type": "integer",
                    "description": (
                        "Max rows to return (default 100). A negative limit "
                        "resolves to the SQLHANDLER_MAX_ROWS cap (decision D4) "
                        "instead of the whole table."
                    ),
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "Optional continuation offset (rows to skip). A truncated result's "
                        "marker names the exact next offset — pass it here to page the same "
                        "result without re-scanning the earlier rows."
                    ),
                },
                "output_format": {
                    "type": "string",
                    "enum": ["markdown", "json", "csv"],
                    "description": "Result rendering (default markdown).",
                },
                "version_as_of": {
                    "type": "integer",
                    "description": (
                        "Optional historical snapshot for time travel: a Delta snapshot "
                        "version (nfs/onelake) or Iceberg snapshot id."
                    ),
                },
            },
            "required": ["table"],
        },
    ),
    Tool(
        name="column_stats",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Per-column statistics for ONE column: distinct count, null count/%, "
            "min/max, q25/q50/q75 quantiles, and the top-5 values with counts — "
            "over a bounded sample (SQLHANDLER_PROFILE_MAX_ROWS, same cap as "
            "profile_table; never a full-table scan beyond it). Use it to pick "
            "filter values and spot skew before writing SQL."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": (
                        'Table name; use "schema/name" when the source uses schemas, '
                        'or "<db-alias>.<schema>.<table>" for an attached database.'
                    ),
                },
                "column": {"type": "string", "description": "The column to profile."},
                "top_n": {
                    "type": "integer",
                    "description": "How many top values to return (default 5, max 20).",
                },
            },
            "required": ["table", "column"],
        },
    ),
    Tool(
        name="sample_rows",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Preview a table's actual rows plus per-column fill rates (fill %, "
            "null counts), in one bounded call — the 'what does this data look "
            "like' step before writing SQL. Use describe_table for types, "
            "profile_table/column_stats for full statistics — this shows the "
            "rows themselves. The scan stops early (never reads the whole table "
            "for a small sample) and is capped by SQLHANDLER_PROFILE_MAX_ROWS."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": (
                        'Table name; use "schema/name" when the source uses schemas, '
                        'or "<db-alias>.<schema>.<table>" for an attached database.'
                    ),
                },
                "limit": {
                    "type": "integer",
                    "description": (
                        "Max rows to sample (default 20). A negative limit resolves "
                        "to the SQLHANDLER_MAX_ROWS cap (same D4 semantics as scan_table)."
                    ),
                },
                "columns": {
                    "type": "string",
                    "description": "Optional comma-separated list of columns to project.",
                },
            },
            "required": ["table"],
        },
    ),
    Tool(
        name="explain_query",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Estimate one read-only query's cost WITHOUT running it — use when a "
            "query looks slow or expensive, before run_sql. Reports referenced "
            "tables with metadata row counts and bytes-to-scan (each labeled "
            "exact/approx/none), the warm/cold band (is the exact result already "
            "in the L1/L2 result cache), and — with include_plan — DuckDB's own "
            "EXPLAIN tree summary (planning only; the query's data path never "
            "executes). Attached-database queries report confidence none."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": (
                        "The SELECT (or EXPLAIN SELECT) to estimate. Anything else is refused, exactly like run_sql."
                    ),
                },
                "params": {
                    "description": (
                        "Optional bind parameters (object for $placeholders / array for ?) — validated, never executed."
                    ),
                },
                "version_as_of": {
                    "type": "integer",
                    "description": "Optional historical snapshot the estimate describes (Delta version / Iceberg snapshot id).",
                },
                "include_plan": {
                    "type": "boolean",
                    "description": (
                        "Also compute DuckDB's EXPLAIN (FORMAT JSON) plan summary "
                        "(default false — rows + bytes + warm/cold only)."
                    ),
                },
            },
            "required": ["sql"],
        },
    ),

Tool(
        name="ask_data",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Turn a plain-language data question into a SQL plan — never executes. "
            "For 'how many work orders are overdue?' / 'answer this question about "
            "the data': keyword-searches the tables (top 5), describes the best hit "
            "(up to 20 columns, + catalog docs), optionally profiles up to 6 of its "
            "columns, then drafts one candidate SELECT and a suggested follow-up. "
            "Output is markdown ending in a 'run this with run_sql' footer — "
            "execution is ALWAYS a separate, explicit run_sql call (the plan/apply "
            "separation); the execute argument is accepted for symmetry but has no "
            "effect. If the answer should be a chart, run the draft, then hand the "
            "same SQL to a charting tool (e.g. the seaborn MCP plot tool's `sql` "
            "argument)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "question": {
                    "type": "string",
                    "description": (
                        "The question in plain language (keywords are matched "
                        "against table/column names and catalog docs)."
                    ),
                },
                "execute": {
                    "type": "boolean",
                    "description": (
                        "Accepted for call-site symmetry, deliberately WITHOUT effect: "
                        "ask_data never executes — run the drafted SQL with run_sql."
                    ),
                },
            },
            "required": ["question"],
        },
    ),
    # ---- admin twins (task-6): the administration plane. Registered like
    # every other tool so tools/list is the single contract surface, but
    # each one is ADMIN-GATED AT THE TOOL LEVEL (require_admin's is_admin
    # check in-process — MCP has no HTTP routes for middleware to guard);
    # a non-admin caller gets the SAME 403-shaped structured error.

    Tool(
        name="query_submit",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=False, open_world=True),
        description=(
            "Start an async query job and return its job_id immediately — for "
            "queries that may outlive a tool-call timeout. The read-only guard "
            "applies at SUBMIT time (DDL is refused, same as run_sql; with "
            "SQLHANDLER_MCP_READONLY=0 a DDL job can be submitted and this "
            "tool is NOT read-only); the job "
            "runs on the same engine path with the same SQLHANDLER_QUERY_TIMEOUT "
            "(600s default, watchdog-enforced) and SQLHANDLER_MAX_ROWS cap. "
            "Poll query_status, then fetch ONCE with query_result. The registry "
            "is in-memory (a restart clears it) and bounded by SQLHANDLER_MAX_JOBS "
            "(default 8; beyond the cap the submit is refused)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "The SQL SELECT to run (read-only guard applies at submit).",
                },
                "limit": {
                    "type": "integer",
                    "description": "Optional max rows (SQLHANDLER_MAX_ROWS caps it either way).",
                },
                "params": {
                    "description": (
                        "Optional bind parameters: an object for named $placeholders "
                        "or an array for positional ?."
                    ),
                },
                "version_as_of": {
                    "type": "integer",
                    "description": "Optional historical snapshot (Delta version / Iceberg snapshot id).",
                },
            },
            "required": ["sql"],
        },
    ),
    Tool(
        name="query_status",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
        description=(
            "Poll an async query job: state (running/done/error/cancelled), "
            "elapsed_ms, error, and — when done and not yet fetched — the column "
            "names and row count. No row data; fetch rows with query_result."
        ),
        input_schema={
            "type": "object",
            "properties": {"job_id": {"type": "string", "description": "The job id from query_submit."}},
            "required": ["job_id"],
        },
    ),
    Tool(
        name="query_result",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=False, open_world=False),
        description=(
            "Fetch a finished async query job's result ONCE (markdown default, "
            "json, csv), then the spooled result is freed from memory — a second "
            "fetch of the same job is refused (resubmit instead)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "The job id from query_submit."},
                "output_format": {
                    "type": "string",
                    "enum": ["markdown", "json", "csv"],
                    "description": "Result rendering (default markdown).",
                },
            },
            "required": ["job_id"],
        },
    ),
    Tool(
        name="query_cancel",
        annotations=_tool_annotations(read_only=False, destructive=False, idempotent=True, open_world=False),
        description="Cancel a running async query job (DuckDB interrupt).",
        input_schema={
            "type": "object",
            "properties": {"job_id": {"type": "string", "description": "The job id from query_submit."}},
            "required": ["job_id"],
        },
    ),
    Tool(
        name="query_save",
        annotations=_tool_annotations(read_only=False, destructive=False, idempotent=False, open_world=False),
        description=(
            "Save a parameterized query under a name for reuse: "
            "query_save(name, sql, params, description). The SQL is validated at "
            "save time (parsed; SELECT-only while the read-only mode is on) and "
            "params are stored as BIND parameters ($name / ? placeholders — never "
            "string-interpolated). WRITES ARE AUTH-GATED: when SQLHANDLER_API_TOKEN "
            "or MCP_API_KEYS/SQLHANDLER_API_KEYS is configured, an unauthenticated "
            "save is refused; with no credential configured (single-user-local "
            "mode) saves are allowed."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Short name to address the query by (1-128 chars)."},
                "sql": {
                    "type": "string",
                    "description": 'The SQL template, with $name / ? placeholders for parameters (e.g. "SELECT * FROM t WHERE kind = $kind").',
                },
                "params": {
                    "description": "Optional default bind parameters (object for $names or array for ?).",
                },
                "description": {"type": "string", "description": "Optional human note (what/why)."},
            },
            "required": ["name", "sql"],
        },
    ),
    Tool(
        name="query_list",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
        description="List saved parameterized queries (name, SQL, default params, description).",
        input_schema={"type": "object", "properties": {}},
    ),
    Tool(
        name="query_delete",
        annotations=_tool_annotations(read_only=False, destructive=True, idempotent=True, open_world=False),
        description=("Delete a saved query by name. WRITES ARE AUTH-GATED (same posture as query_save)."),
        input_schema={
            "type": "object",
            "properties": {"name": {"type": "string", "description": "The saved-query name to delete."}},
            "required": ["name"],
        },
    ),
    Tool(
        name="query_saved",
        annotations=_tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=True),
        description=(
            "Run a saved parameterized query by name. Call-time params override "
            "stored ones (dict merge) and travel as BIND parameters — the stored "
            "SQL is never string-interpolated. The read-only guard is re-applied "
            "at run time; with SQLHANDLER_MCP_READONLY=0 a saved DDL template "
            "runs and this tool is NOT read-only. output_format/limit/version_"
            "as_of work like run_sql."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "The saved-query name."},
                "params": {
                    "description": "Optional bind params overriding the stored defaults (object for $names / array for ?).",
                },
                "limit": {"type": "integer", "description": "Optional max rows (SQLHANDLER_MAX_ROWS caps it)."},
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "Optional continuation offset (rows to skip). A truncated result's "
                        "marker names the exact next offset — pass it here to page the same "
                        "result without re-scanning the earlier rows."
                    ),
                },
                "output_format": {
                    "type": "string",
                    "enum": ["markdown", "json", "csv"],
                    "description": "Result rendering (default markdown).",
                },
                "version_as_of": {
                    "type": "integer",
                    "description": "Optional historical snapshot (Delta version / Iceberg snapshot id).",
                },
            },
            "required": ["name"],
        },
    ),
]

mcp = Server(
    "sqlhandler",
    title="SQLhandler MCP Server",
    # Single-sourced from sqlhandler.__version__ so the MCP handshake,
    # /api/status and pyproject.toml always agree (bump_version.sh updates
    # __init__.py; hardcoding a second number here is how 0.5.1/0.5.3/0.6.0
    # drifted apart).
    version=__version__,
    description=("Direct, fast SQL access to columnar data (OneLake/Delta, S3/MinIO/Parquet, Iceberg) as MCP tools."),
    instructions=(
        "Direct, fast access to columnar data (OneLake/Delta or S3/MinIO/Parquet) "
        "as an EzPresto replacement. Use list_tables to discover tables, describe_table "
        "for schema, profile_table for column statistics (value ranges, null %, distinct "
        "counts — helps write correct filters first try), column_stats for one column's "
        "top values and quantiles, and run_sql / scan_table to "
        "query. Prefers predicate filters and column projections to avoid full scans. "
        "When external databases are attached (see the list_tables output), their tables "
        "are addressed as <db-alias>.<schema>.<table>, join-able with lake tables in one "
        "query, and strictly read-only. For queries that may run long, query_submit "
        "starts an async job (poll query_status, fetch once with query_result, "
        "query_cancel to stop); query_save/query_saved reuse parameterized queries."
    ),
    on_list_tools=_handle_list_tools,
    on_call_tool=_handle_call_tool,
    # Resources + prompts (see mcp_resources.py): the other MCP primitives.
    # The handlers reuse the process-wide engine and its caches via _handler.
    on_list_resources=mcp_resources.handle_list_resources,
    on_list_resource_templates=mcp_resources.handle_list_resource_templates,
    on_read_resource=mcp_resources.handle_read_resource,
    on_list_prompts=mcp_resources.handle_list_prompts,
    on_get_prompt=mcp_resources.handle_get_prompt,
)

def _env_list(name: str) -> list[str]:
    """Parse a comma-separated env list into a clean list (empty when unset)."""
    raw = os.environ.get(name, "").strip()
    return [item.strip() for item in raw.split(",") if item.strip()]


def _truthy(name: str, default: str = "0") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


# The SDK-side switch stays OFF: the SDK middleware rejects EVERY request
# (421) when its allowed_hosts list is empty, and a pod cannot know which
# externally-visible hostnames clients use (service DNS, ingress FQDN,
# port-forward) — flipping it on unconfigured would break every deployment.
# The equivalent protection runs in _McpTransportGuard below, which applies
# the same checks with deployment-configurable lists.
_transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)


class _McpTransportGuard:
    """DNS-rebinding protection for ``/mcp`` (audit quick win, default ON).

    Same checks as the MCP SDK's transport-security middleware, but with
    deployment-configurable lists (both envs re-read per request, like the
    API-key gate) and a default that does not reject legitimate clients:

    * **Origin** — any request that presents an ``Origin`` header must match
      ``SQLHANDLER_ALLOWED_ORIGINS`` (the same list the CORS middleware
      uses; decision D3). Browsers attach Origin to every cross-site /
      DNS-rebound request; MCP clients (Python/TS SDKs, curl, DSH) attach
      none — so the default (no origins configured) blocks exactly the
      browser path while every legitimate MCP client is unaffected.
    * **Host** — when ``SQLHANDLER_ALLOWED_HOSTS`` is set, the ``Host``
      header must match an entry (exact, or ``host:*`` port wildcard — the
      SDK's pattern) or the request is refused with 421; a missing Host
      header is refused too. Unset (default): no Host allowlist, because
      strict pinning without knowing the deployment's externally-visible
      hostnames rejects ALL traffic (the SDK's own middleware has no
      deployment discovery either). The chart value ``mcp.allowedHosts``
      makes strict pinning a one-line opt-in.

    The SDK-side switch stays off for the same reason (an empty SDK
    allowlist 421s every request); Content-Type validation of POSTs still
    runs SDK-side and is not duplicated here.
    """

    def __init__(self, app):
        self.app = app

    @staticmethod
    def _matches(value: str, patterns: list[str]) -> bool:
        """Exact or ``base:*`` port-wildcard match (the SDK's semantics)."""
        if value in patterns:
            return True
        for pattern in patterns:
            if pattern.endswith(":*") and value.startswith(pattern[:-1]):
                return True
        return False

    @classmethod
    def _reject(cls, scope) -> tuple[int, str] | None:
        """(status, message) when the request fails a header check, else None."""
        host = origin = ""
        for k, v in scope.get("headers", []):
            lk = k.lower() if isinstance(k, bytes) else k
            if lk == b"host" and not host:
                host = v.decode("latin-1").strip()
            elif lk == b"origin" and not origin:
                origin = v.decode("latin-1").strip()
        if not host:
            return 421, "Missing Host header"
        allowed_hosts = _env_list("SQLHANDLER_ALLOWED_HOSTS")
        if allowed_hosts and not cls._matches(host, allowed_hosts):
            return 421, "Invalid Host header"
        if origin and not cls._matches(origin, _env_list("SQLHANDLER_ALLOWED_ORIGINS")):
            return 403, "Invalid Origin header"
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "").startswith("/mcp"):
            verdict = self._reject(scope)
            if verdict is not None:
                status, message = verdict
                resp = Response(message, status_code=status)
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


class _ProbesAuthMiddleware:
    """Optional auth gate on ``/metrics`` and ``/ready`` (default OFF).

    ``SQLHANDLER_METRICS_AUTH=1`` requires a valid credential from the same
    sources the other gates use — ``SQLHANDLER_API_TOKEN`` (the /api token)
    or the /mcp API keys (``MCP_API_KEYS`` / ``SQLHANDLER_API_KEYS``) — via
    ``Authorization: Bearer``, ``X-API-Key`` or ``X-API-Token``, compared
    constant-time. Default OFF keeps today's behavior (both endpoints
    unauthenticated). When enabled with NO credential source configured the
    gate fails CLOSED (401 for everyone) with a loud startup warning —
    a metrics gate without a secret would be theater. Liveness probes
    should keep using /health (always open).
    """

    def __init__(self, app):
        self.app = app

    @staticmethod
    def _expected() -> list[str]:
        # Comma-separated, same as the /api middleware (cross-validation
        # 2026-11-12, P3: a rotation list authenticated /api but locked
        # /metrics out because this read the whole string as ONE token).
        expected = [
            t.strip() for t in os.environ.get("SQLHANDLER_API_TOKEN", "").split(",") if t.strip()
        ]
        expected.extend(_McpApiKeyMiddleware._keys())
        return [t for t in expected if t]

    async def __call__(self, scope, receive, send):
        gated = scope["type"] == "http" and scope.get("path", "") in ("/metrics", "/ready")
        if gated and _truthy("SQLHANDLER_METRICS_AUTH"):
            provided = ""
            for k, v in scope.get("headers", []):
                lk = k.lower() if isinstance(k, bytes) else k
                if lk == b"authorization":
                    scheme, _, token = v.decode("latin-1").partition(" ")
                    if scheme.lower() == "bearer":
                        provided = token.strip()
                    break
                if lk in (b"x-api-key", b"x-api-token"):
                    provided = v.decode("latin-1").strip()
                    break
            expected = self._expected()
            ok = bool(provided) and any(
                hmac.compare_digest(provided.encode("utf-8"), candidate.encode("utf-8"))
                for candidate in expected
            )
            if not ok:
                resp = JSONResponse(
                    {"error": "unauthorized: /metrics and /ready are gated (SQLHANDLER_METRICS_AUTH)"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


async def _run_stdio(server: Server) -> None:
    """Serve over stdio until the client closes the pipe."""
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


# --------------------------------------------------------------------------
# Process-wide engine + warm-up
# --------------------------------------------------------------------------

_handler_lock = threading.Lock()
_handler_singleton: SqlEngine | None = None


def _seed_policy_from_configmap() -> None:
    """One-time policy migration: copy the SEED file (the read-only
    ConfigMap mount, SQLHANDLER_POLICY_SEED_FILE) to the LIVE policy file
    (the writable claim, SQLHANDLER_POLICY_FILE) when the live file does
    not exist yet (values: security.policy.existingClaim +
    seedFromConfigMap).

    Claim mode without a live file = an empty policy store — every gated
    surface fails closed, so seeding on first boot is what makes the
    ConfigMap→PVC switch zero-downtime for existing deployments. Idempotent
    by construction: once the live file exists, the seed is ignored FOREVER
    (the live file is the truth from then on; ConfigMap edits stop
    applying — the documented trade of the writable-policy mode).

    ATOMIC by construction (temp file in the live directory + os.replace).
    This matters because the claim is RWX and SHARED: with 2+ replicas
    booting together, a plain copyfile let a second replica's hot-reload
    observe a HALF-WRITTEN policy. The store's reaction to a truncated file
    is to keep the previous valid policy — but on FIRST boot there is no
    previous policy, so the loader returns the _BROKEN_POLICY sentinel and
    the pod fails CLOSED (every covered table hidden) until the next
    successful reload. A torn read is therefore not a cosmetic blip: it is
    a self-inflicted outage on the very rollout that was supposed to be
    zero-downtime. os.replace is atomic on the same filesystem, so a reader
    sees either "no file yet" or the complete document.

    Concurrency: replicas may race, but every writer writes the SAME bytes
    from the same seed, and each replace is atomic — last writer wins with a
    complete document. No lock is needed.

    Best-effort: any failure logs loudly and continues (the pod must boot;
    an operator can seed by hand via kubectl exec cp).
    """
    seed = os.environ.get("SQLHANDLER_POLICY_SEED_FILE", "").strip()
    live = os.environ.get("SQLHANDLER_POLICY_FILE", "").strip()
    if not seed or not live or seed == live:
        return
    if os.path.exists(live):
        return  # the live file exists — the seed's one-time job is done
    tmp = ""
    try:
        directory = os.path.dirname(os.path.abspath(live))
        os.makedirs(directory, exist_ok=True)
        # Read the seed fully BEFORE creating the temp file: a missing/
        # unreadable seed must not leave an empty .tmp behind.
        with open(seed, "rb") as fh:
            payload = fh.read()
        fd, tmp = tempfile.mkstemp(prefix=".policy-seed-", suffix=".tmp", dir=directory)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, live)
        logger.info("policy seeded: %s -> %s (one-time migration; ConfigMap edits stop applying)", seed, live)
    except OSError as exc:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        logger.error("policy seeding FAILED (%s -> %s): %s — seed by hand: kubectl exec cp", seed, live, exc)

# --------------------------------------------------------------------------
# Policy WRITE posture (read-only-filesystem detection) - additive.
# --------------------------------------------------------------------------


def _policy_write_posture() -> dict:
    """Whether the configured policy file's location is WRITABLE, probed
    side-effect-free (no probe file is ever created: on a read-only mount
    that is just noise, and a probe must never leave litter behind).

    WHY this exists: the live SQLhandler 3.9.0 deployment mounts the policy
    file from a ConfigMap (read-only filesystem). Enforcement works (reads
    fine) but every admin write - panel policy edits, key-mint grant
    binding - fails at the LAST moment with a raw "[Errno 30] Read-only
    file system" errno string. The operator discovered the degraded state
    only by clicking a button. This posture makes the state visible at
    startup (a loud warning), at the point of failure (an actionable
    message naming both remedies), and on /health (a probe-visible flag).

    Never raises: any probe failure degrades to ``writable=False`` with a
    ``reason`` - a location we cannot prove writable is reported as not
    writable (fail-safe for the warning path; the write path itself still
    reports its real errno).

    NOT SAFE TO CALL FROM A LIVENESS PROBE. ``os.access``/``exists`` are
    synchronous syscalls: on a HUNG mount (a stale NFS handle - and claim mode
    requires a network filesystem) they block the event loop until the kernel
    gives up. The kubelet's livenessProbe has a 5s timeout, so probing here
    from /health would restart-loop every replica of exactly the deployment
    this feature exists to enable. /health therefore reads the STARTUP-CACHED
    value (:func:`_cached_policy_write_posture`) and never touches the
    filesystem; /ready (which gates traffic, not process life) may refresh it.
    """
    path = _policy.policy_file_path()
    if not path:
        return {
            "path": None,
            "writable": False,
            "reason": "no policy file configured (SQLHANDLER_POLICY_FILE unset) - nothing to persist to",
        }
    target = Path(path)
    parent = target.parent if str(target.parent) else Path(".")
    try:
        # W_OK on the DIRECTORY is the cheap read-only-mount detector: a
        # ConfigMap mount refuses every create, and mode bits lie for root
        # anyway (root ignores them but still hits EROFS). os.access(W_OK)
        # answers "could THIS euid create files here" without creating
        # anything.
        if not os.access(parent, os.W_OK):
            return {
                "path": path,
                "writable": False,
                "reason": f"policy directory {parent} is not writable (read-only mount, e.g. ConfigMap mode)",
            }
        # The file itself may exist and be read-only even inside a
        # writable directory (chmod 0444 policy.json); W_OK on the file
        # catches that without mutating it.
        if target.exists() and not os.access(target, os.W_OK):
            return {
                "path": path,
                "writable": False,
                "reason": f"policy file {path} exists but is not writable by this process",
            }
        return {
            "path": path,
            "writable": True,
            "reason": "policy file location is writable (panel edits persist)",
        }
    except OSError as exc:
        # A probe must never raise - degrade quietly to "not writable"
        # (the warning path is fail-safe; the real write still surfaces
        # its true errno at the point of failure).
        return {"path": path, "writable": False, "reason": f"writability probe failed: {exc}"}


#: Startup snapshot of the write posture. Computed ONCE (in main(), before
#: the server accepts traffic) and read by /health, so the LIVENESS path never
#: performs blocking filesystem I/O. A hung mount must never be able to
#: restart-loop a pod - see _policy_write_posture's docstring.
_POLICY_WRITE_POSTURE: dict = {}


def _cached_policy_write_posture() -> dict:
    """The cached write posture ({} before the first computation).

    Read by /health. Deliberately does NOT recompute: a liveness probe must
    answer from memory. /ready and the startup log refresh the cache via
    :func:`_refresh_policy_write_posture`.
    """
    return dict(_POLICY_WRITE_POSTURE)


def _refresh_policy_write_posture() -> dict:
    """Recompute + cache the write posture (startup, and /ready)."""
    global _POLICY_WRITE_POSTURE
    posture = _policy_write_posture()
    _POLICY_WRITE_POSTURE = posture
    return posture


def _log_saved_query_durability() -> None:
    """Say WHERE saved queries persist, and whether that place survives a
    restart — at startup, either way.

    WHY this deserves a startup line at all: a saved query is operator
    CONTENT (a template someone deliberately authored), not cache. Unset,
    the store falls back to SQLHANDLER_CACHE_DIR, which the chart points at
    /tmp/sqlhandler-cache — an emptyDir. Saved queries then vanish on every
    pod restart AND diverge per replica (a query saved through one replica is
    invisible to the others). That is silent data loss of the kind that only
    surfaces when someone looks for a query they know they saved.

    The catalog store got an explicit PVC path in the chart; saved queries
    did not, which was an inconsistency rather than a decision. This line
    makes whichever posture is in force visible without reading the chart.
    """
    try:
        path = _saved.saved_queries_path()
    except Exception:  # never let a posture line fail startup
        return
    if os.environ.get("SQLHANDLER_SAVED_QUERIES_PATH", "").strip():
        logger.info("Saved queries persist to %s (durable: an explicit path is configured).", path)
        return
    logger.warning(
        "Saved queries fall back to %s — NOT durable: this is the disk-warm "
        "cache dir (an emptyDir in the chart's default deployment), so saved "
        "queries are lost on restart and each replica keeps its own copy. "
        "Set SQLHANDLER_SAVED_QUERIES_PATH (chart: "
        "semanticCatalog.store.savedQueriesPath) to a PVC path to persist them.",
        path,
    )


def _log_policy_enforcement_posture() -> None:
    """State at startup whether policy restrictions are actually IN FORCE.

    A missing policy file resolves to the PERMISSIVE default (no filters, no
    masks, nothing hidden) so a fresh install can be administered. That is
    deliberate — but "no restrictions" and "restrictions I configured" look
    identical from a query result, so the distinction has to be said out
    loud exactly once, at startup, where an operator will see it.

    Writable posture is a separate question (can the PANEL persist edits) and
    is logged by :func:`_log_policy_write_posture`.
    """
    if not _policy.policy_enabled():
        return
    path = _policy.policy_file_path()
    if not path:
        return
    if os.path.exists(path):
        return  # a file exists; load_policy has already logged its state
    logger.warning("=" * 72)
    logger.warning(
        "POLICY IS NOT RESTRICTING ANYTHING: %s does not exist, so the server is "
        "serving the PERMISSIVE DEFAULT (every table visible, no column masked). "
        "This is the normal bootstrap state for a fresh install — author the policy "
        "in the admin panel to restrict access. If you expected restrictions to be "
        "in force, the policy file was never seeded or has been removed.",
        path,
    )
    logger.warning("=" * 72)


def _log_policy_write_posture() -> None:
    """Say the policy write posture OUT LOUD at startup, either way.

    Not-writable is a WARNING banner (matching the optional-auth style):
    the deployment is silently degraded - policy enforcement works, but
    the admin panel's policy editor and the key-mint grant binding cannot
    persist, and the operator only finds out by clicking a button and
    reading a raw errno. Writable is a single INFO line.
    """
    posture = _refresh_policy_write_posture()
    if posture["writable"]:
        logger.info("policy file is WRITABLE (%s): admin panel edits persist.", posture["path"])
        return
    logger.warning("=" * 72)
    logger.warning(
        "Policy file is served READ-ONLY (%s): %s. The admin panel's policy editor "
        "and key-mint grant binding CANNOT persist (every admin write fails). "
        "Remedy: switch the chart to claim mode (security.policy.existingClaim, "
        "optionally with security.policy.seedFromConfigMap to migrate the current "
        "policy) or administer the policy via kubectl.",
        posture["path"] or "(no SQLHANDLER_POLICY_FILE)",
        posture["reason"],
    )
    logger.warning("=" * 72)


def _handler() -> SqlEngine:
    """Return the process-wide SqlEngine, building it on first use.

    The data source is selected by SQLHANDLER_BACKEND (onelake by default,
    or s3/minio) and its config is built from the environment. On first use
    the engine is created and, when pre-warm tables are configured, a daemon
    thread warms the describe cache in the background so the first agent
    describe is already a cache hit.
    """
    global _handler_singleton
    with _handler_lock:
        if _handler_singleton is None:
            load_dotenv()
            # One-time policy migration BEFORE anything reads the policy
            # store (the keys store + every admin route read it).
            _seed_policy_from_configmap()
            # Federated multi-source mode (SQLHANDLER_SOURCES) or single backend.
            provider = load_source_providers()
            if provider is None:
                _, config = load_backend_config()
                provider = make_provider(config)
            cache = load_cache_config()
            _handler_singleton = SqlEngine(
                provider,
                cache_ttl=cache.ttl_seconds,
                dataset_cache_ttl=cache.dataset_cache_ttl,
                dataset_cache_tables=cache.dataset_cache_tables,
                version_check_interval=cache.version_check_interval,
                list_async_refresh=cache.list_async_refresh,
            )
            # Prewarm: explicit SQLHANDLER_PREWARM_TABLES wins; otherwise the
            # busiest tables from the previous run (usage counts persisted in
            # the disk-warm cache) are warmed — the server teaches itself
            # what to prewarm instead of relying on a hand-maintained list.
            prewarm_tables = cache.prewarm_tables or _handler_singleton.usage_top_tables()
            if prewarm_tables:
                logger.info(
                    "prewarming schema cache for %d table(s)%s",
                    len(prewarm_tables),
                    "" if cache.prewarm_tables else " (usage-driven)",
                )
                threading.Thread(
                    target=_prewarm,
                    args=(_handler_singleton, prewarm_tables),
                    daemon=True,
                    name="sqlhandler-prewarm",
                ).start()
        return _handler_singleton


def _prewarm(handler: SqlEngine, tables: tuple[str, ...]) -> None:
    """Warm the schemas for the tables your queries hit most often."""
    try:
        outcomes = handler.prewarm(tables)
        failed = [t for t, o in outcomes.items() if o != "ok"]
        if failed:
            logger.warning("prewarm failed for: %s", ", ".join(failed))
        else:
            logger.info("prewarmed describe cache for %d table(s)", len(outcomes))
    except Exception:
        logger.exception("prewarm failed")


# --------------------------------------------------------------------------
# Tool implementations
# --------------------------------------------------------------------------


def list_tables(*, caller=None) -> str:
    """List the tables available in the configured data source.

    ``caller`` (identity spine) scopes the list: tables the caller's policy
    HIDES are omitted, and the per-caller cache key is used.
    """
    try:
        handler = _handler()
        tables = handler.list_tables(caller=caller)
        lines: list[str]
        if not tables:
            lines = ["No tables found in the configured data source."]
        else:
            lines = ["Tables:"]
            n_virtual = 0
            for t in tables:
                # Catalog descriptions annotate the list when present (compact:
                # name first, description after an em dash), so agents can pick
                # the right table without a describe round-trip per candidate.
                desc = handler.table_description(t)
                if t.format == "virtual":
                    n_virtual += 1
                    lines.append(f"  - {t.name} (VIRTUAL)" + (f" — {desc}" if desc else ""))
                else:
                    lines.append(f"  - {t.name}" + (f" — {desc}" if desc else ""))
            if n_virtual:
                lines.append(
                    f"  ({n_virtual} VIRTUAL table{'s' if n_virtual != 1 else ''} — computed on the fly "
                    "from their semantic-catalog definitions; query them like any other table)"
                )
        # Attached external databases (read-only): listed with fully-qualified
        # names so agents can address them in run_sql / describe_table
        # directly. Best-effort — a database that is down must not fail the
        # lake listing.
        try:
            for db in handler.attached_databases():
                lines.append("")
                if db.get("error"):
                    lines.append(
                        f"Attached database {db['name']} ({db['type']}, {db['uri']}): unavailable — {db['error']}"
                    )
                    continue
                lines.append(
                    f"Attached database {db['name']} ({db['type']}, {db['uri']}, "
                    "read-only) — address tables as <db-alias>.<schema>.<table>:"
                )
                for t in db.get("tables", []):
                    lines.append(f"  - {t['qualified']}")
                if db.get("truncated"):
                    lines.append(f"  … and {db['truncated']} more (use describe_table to confirm)")
        except Exception as exc:
            lines.append(f"(attached-database listing unavailable: {exc})")
        return "\n".join(lines)
    except Exception as exc:
        return _ToolError(f"Error listing tables: {exc}")


def describe_table(table: str, *, caller=None) -> str:
    """Return column names, types, and the canonical URI for a table.

    ``caller`` (identity spine) applies policy: hidden tables refuse, masked
    columns are omitted, and the describe cache is keyed per policy hash.
    """
    try:
        handler = _handler()
        info = handler.describe_table(table, caller=caller)
        lines = [f"Table: {info['table']}", f"URI: {info['uri']}"]
        if info.get("virtual"):
            lines.append("Kind: VIRTUAL — computed on the fly from its semantic-catalog definition")
        if info.get("description"):
            lines.append(f"Description: {info['description']}")
        if info.get("aliases"):
            lines.append(f"Also known as: {', '.join(info['aliases'])}")
        lines.append("Columns:")
        for c in info["columns"]:
            line = f"  - {c['name']}: {c['type']}"
            if c.get("description"):
                line += f" — {c['description']}"
            lines.append(line)
        return "\n".join(lines)
    except Exception as exc:
        return _ToolError(f"Error describing table: {exc}")


def profile_table(table: str, columns: list[str] | None = None, *, caller=None) -> str:
    """Return per-column statistics for a table as a markdown table.

    ``caller`` (identity spine) profiles through the caller's masking view
    and keys the profile cache per policy hash.
    """
    try:
        handler = _handler()
        p = handler.profile_table(table, columns=columns, caller=caller)
        header = [f"Table: {p['table']}"]
        if p.get("n_rows") is not None:
            header.append(
                f"Rows: {p['n_rows']}"
                + (
                    f" (profiled {p['profiled_rows']}, capped by SQLHANDLER_PROFILE_MAX_ROWS)"
                    if p.get("profile_max_rows", 0) > 0 and p.get("profiled_rows") == p.get("profile_max_rows")
                    else ""
                )
            )
        import pandas as pd

        df = pd.DataFrame(p["columns"])
        # Same escape contract as _arrow_to_markdown (cross-validation
        # 2026-11-12, P2): a pipe or newline in a column name / min-max value
        # otherwise splits the row and an LLM reads the wrong column.
        df = _escape_markdown_cells(df)
        return "\n".join(header) + "\n\n" + df.to_markdown(index=False)
    except Exception as exc:
        return _ToolError(f"Error profiling table: {exc}")


def search_tables(query: str, *, caller=None) -> str:
    """Keyword search over table names/columns/catalog descriptions.

    ``caller`` (identity spine) hides tables the caller's policy does not
    expose — search must not become an existence oracle for them.
    """
    try:
        handler = _handler()
        results = handler.search_tables(query, caller=caller)
        if not results:
            return f"No tables match {query!r}. Try broader keywords, or run list_tables."
        lines = [f"Found {len(results)} table(s) matching {query!r}:"]
        for r in results:
            line = f"  - {r['table']} ({r['format']})"
            if r["matched_columns"]:
                line += f" — columns: {', '.join(r['matched_columns'])}"
            lines.append(line)
            if r["description"]:
                lines.append(f"      {r['description']}")
        return "\n".join(lines)
    except Exception as exc:
        return _ToolError(f"Error searching tables: {exc}")


def run_sql(
    sql: str,
    limit: int | None = None,
    output_format: str = "markdown",
    params: object | None = None,
    version_as_of: int | None = None,
    *,
    offset: int = 0,
    caller=None,
) -> str:
    """Execute a SQL query against the source tables and return results.

    Read-only by default (fleet decision D2): the same DuckDB-parser guard
    the web API uses rejects every non-SELECT statement (multi-statement
    DDL, INSERT/UPDATE/DELETE, ATTACH, COPY, PRAGMA/SET, EXPLAIN of a
    write). ``SQLHANDLER_MCP_READONLY=0`` restores the old DDL capability
    for trusted callers; the guard re-reads the env per call so the flip
    needs no restart. Queries that touch an attached external catalog stay
    SELECT-only regardless (engine-level, see sqlhandler/engine.py).

    Args:
        sql: The SQL SELECT to run against the source tables.
        limit: Optional max rows to return; SQLHANDLER_MAX_ROWS (default 1000)
            caps the result either way.
        output_format: markdown (default) | json | csv.
        params: optional bind parameters (named dict or positional list).
        offset: continuation cursor — rows to skip before the page. A truncated
            result's marker names the exact next offset; the engine fetches
            offset+limit rows and the page is sliced out of that prefix.
    """
    try:
        fmt = _validate_output_format(output_format)
        page_offset = _resolve_offset(offset)
        # Write tier FIRST (classification before the read guard): when the
        # global flag is ON, a single classified scratch-write statement is
        # ADMITTED here (the read guard would refuse it by shape) and the
        # write summary returns in place of rows. Everything else -
        # multi-statement scripts, DDL, PRAGMA - still hits the D2 guard
        # below exactly as today (the new flag gates only the new
        # capability). Flag off (default): this branch is inert and the
        # guard below sees the statement first, byte-identically.
        if _writes.writes_enabled():
            classes = _writes.classify_sql(sql)
            if len(classes) == 1 and classes[0].kind == _writes.CLASS_WRITE_SCRATCH:
                arrow = _handler().execute_write(sql, params=params, caller=caller)
                return _write_summary_output(arrow, fmt=fmt)
            if len(classes) == 1 and classes[0].kind == _writes.CLASS_WRITE_OTHER:
                # Surface the classifier's OWN reason (audit 2026-11-12): a
                # statement the write tier knows it cannot serve (e.g. COPY,
                # which writes a FILE through a filesystem-locked connection)
                # used to fall through to the generic D2 "not allowed" text,
                # hiding the actionable rewrite hint.
                reason = getattr(classes[0], "reason", "") or "this statement is not a supported write"
                raise _writes.WriteError(reason)
        if mcp_readonly_enabled():
            # Decision D2: MCP callers get the web API's read-only guarantee
            # by default. ValueError -> the "Error running SQL:" text below,
            # with the env named in the message.
            sql = assert_mcp_readonly(sql)
        handler = _handler()
        arrow = handler.query_duckdb(
            sql,
            limit=_fetch_limit(limit, page_offset),
            params=params,
            version_as_of=version_as_of,
            caller=caller,
        )
        return _arrow_to_output(arrow, max_rows=limit, fmt=fmt, offset=page_offset, tool="run_sql")
    except Exception as exc:
        return _ToolError(f"Error running SQL: {_errors.enrich(str(exc))}")


def _write_summary_output(arrow, fmt: str = "markdown") -> str:
    """Render one write summary (rows -> the write's summary row)."""
    try:
        import pyarrow as pa

        if isinstance(arrow, pa.RecordBatchReader):
            arrow = arrow.read_all()
    except Exception:
        pass
    if fmt == "json":
        return _arrow_to_output(arrow, max_rows=1, fmt="json")
    if fmt == "csv":
        return _arrow_to_output(arrow, max_rows=1, fmt="csv")
    row = {k: arrow.column(k)[0].as_py() for k in arrow.column_names} if arrow.num_rows else {}
    lines = [
        "Write complete.",
        "",
        f"- target: {row.get('target', '')}",
        f"- backend: {row.get('backend', '')} scratch",
        f"- rows written: {row.get('rows_written', 0)} ({row.get('mode', '')})",
        f"- duration_ms: {row.get('duration_ms', '')}",
        "",
        "Read it back with run_sql (the scratch table appears in list_tables).",
    ]
    return "\n".join(lines)


def scan_table(
    table: str,
    columns: str | None = None,
    limit: int = 100,
    output_format: str = "markdown",
    version_as_of: int | None = None,
    *,
    offset: int = 0,
    caller=None,
) -> str:
    """Fetch rows/columns from a table via pyarrow (columnar).

    Prefer run_sql when filters or aggregations can be pushed into the scan;
    use this to sample raw columns or feed a programmatic caller without
    writing SQL.

    Args:
        table: Table name (schema/name when the source uses schemas).
        columns: Optional comma-separated list of columns to project.
        limit: Max rows to return (default 100). Per decision D4, a missing
            or negative limit (the historical "whole table") resolves to the
            ``SQLHANDLER_MAX_ROWS`` cap — and the SAME resolved positive
            value feeds the output rendering, so no row is ever silently
            dropped at the boundary (``limit=-1`` used to reach pandas'
            ``.head(-1)``, which drops the LAST row). An explicit positive
            limit is honored exactly; ``SQLHANDLER_MAX_ROWS=0`` (cap
            disabled) resolves the negative/missing case to unlimited.
        output_format: markdown (default) | json | csv.
        offset: continuation cursor — rows to skip before the page (the
            truncation marker names the next offset; the scan fetches
            offset+limit rows and the page is sliced out of that prefix).
    """
    try:
        fmt = _validate_output_format(output_format)
        handler = _handler()
        col_list = [c.strip() for c in columns.split(",") if c.strip()] if columns else None
        page_offset = _resolve_offset(offset)
        resolved_limit = _resolve_scan_limit(limit)
        arrow = handler.scan_arrow(
            table,
            columns=col_list,
            limit=_fetch_limit(resolved_limit, page_offset),
            version_as_of=version_as_of,
            caller=caller,
        )
        return _arrow_to_output(arrow, max_rows=resolved_limit, fmt=fmt, offset=page_offset, tool="scan_table")
    except Exception as exc:
        return _ToolError(f"Error scanning table: {_errors.enrich(str(exc))}")


def column_stats(table: str, column: str, top_n: int = 5, *, caller=None) -> str:
    """Statistics for ONE column over a bounded sample (additive).

    distinct count, null count/pct, min/max, q25/q50/q75 and the top-N
    values with counts — sampled with the same SQLHANDLER_PROFILE_MAX_ROWS
    cap profile_table uses (never a full-table scan beyond the profile cap).
    """
    try:
        s = _handler().column_stats(table, column, top_n, caller=caller)
        return _column_stats_markdown(s)
    except Exception as exc:
        return _ToolError(f"Error computing column stats: {_errors.enrich(str(exc))}")


def _md_cell(value) -> str:
    """Escape a value for a markdown table cell (pipes/newlines break rows)."""
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _column_stats_markdown(s: dict) -> str:
    """Render one column_stats dict as compact markdown."""
    n_rows = s.get("n_rows")
    scope = (
        f"sampled {s.get('sampled_rows', 0)} of {n_rows} rows"
        if n_rows is not None
        else f"sampled {s.get('sampled_rows', 0)} rows"
    )
    if s.get("sample_cap", 0) and s.get("sampled_rows") == s.get("sample_cap") and n_rows != s.get("sampled_rows"):
        scope += f" (cap {s.get('sample_cap')}, SQLHANDLER_PROFILE_MAX_ROWS)"
    lines = [
        f"Column stats: {s['table']}.{s['column']} ({s.get('type', '')}) — {scope}",
        "",
        "| metric | value |",
        "|---|---|",
        f"| distinct_count (sample) | {_md_cell(s.get('distinct_count'))} |",
        f"| approx_unique (sample) | {_md_cell(s.get('approx_unique'))} |",
        f"| null_count (sample) | {_md_cell(s.get('null_count'))} ({_md_cell(s.get('null_pct'))}%) |",
        f"| min | {_md_cell(s.get('min'))} |",
        f"| max | {_md_cell(s.get('max'))} |",
        f"| q25 / q50 / q75 | {_md_cell(s.get('q25'))} / {_md_cell(s.get('q50'))} / {_md_cell(s.get('q75'))} |",
    ]
    top = s.get("top_values") or []
    if top:
        lines += ["", "Top values (sample):", "", "| value | count |", "|---|---|"]
        for r in top:
            lines.append(f"| {_md_cell(r.get('value'))} | {_md_cell(r.get('count'))} |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# whoami (MCP tool + REST twin) - the caller's own identity + ACL preview
# ---------------------------------------------------------------------------


def whoami(*, caller=None) -> str:
    """The caller's own identity + their OWN ACL view, per table.

    Returns the resolved Caller (audit-safe shape: class/subject/key_fp -
    never a raw key), which ladder rung resolved it, whether the
    identity-required gate is currently on, and ONE entry per provider
    table computed through the engine's ``_effective_rule(info, caller)``:
    visible / row_filter / masked_columns / hidden. The table list is the
    UNFILTERED provider list (engine.list_tables would already omit hidden
    tables; here the point is to SHOW the caller their own view of
    everything) - hidden tables appear with ``visible: false``. Honest for
    anonymous callers too: their default-group view, or everything when no
    policy is configured. A caller NEVER sees another user's view: the
    rules are computed for THIS caller only.

    Note: the per-table view is computed through the engine's real
    ``_effective_rule(info, caller)`` (the Stage-2 policy integration that
    landed in the W-waves), so it matches what enforcement actually does.
    A failure in that computation still degrades to "everything visible"
    rather than raising - whoami is a preview, not an enforcement surface.
    """
    try:
        effective_caller = caller if caller is not None else _identity.ANONYMOUS
        handler = _handler()
        physical = handler._provider_tables()
        tables = list(physical) + list(handler._virtual_infos(physical))
        datasets: list[dict] = []
        has_rule = hasattr(handler, "_effective_rule")
        for info in tables:
            if not has_rule:
                datasets.append(
                    {
                        "table": info.qualified_name,
                        "visible": True,
                        "row_filter": None,
                        "masked_columns": [],
                        "hidden": False,
                    }
                )
                continue
            try:
                rule = handler._effective_rule(info, effective_caller)
            except Exception:
                # Fail-closed honesty: an unresolvable rule must never
                # render the table as open - mark it hidden + not visible.
                datasets.append(
                    {
                        "table": info.qualified_name,
                        "visible": False,
                        "row_filter": None,
                        "masked_columns": [],
                        "hidden": True,
                    }
                )
                continue
            datasets.append(
                {
                    "table": info.qualified_name,
                    "visible": not rule.hidden,
                    "row_filter": rule.row_filter,
                    "masked_columns": sorted(rule.column_masks.keys()),
                    "hidden": bool(rule.hidden),
                }
            )
        payload = {
            "caller": effective_caller.as_audit_dict(),
            "via": effective_caller.via,
            "require_identity": _IdentityRequiredMiddleware._required(),
            "datasets": datasets,
        }
        return json.dumps(payload, indent=2, default=str)
    except Exception as exc:
        return _ToolError(f"Error computing whoami: {_errors.enrich(str(exc))}")


def _whoami_rest_payload(request) -> dict:
    """The REST /api/whoami body - the same contract the MCP whoami tool
    returns, as JSON for the web UI's header identity widget (D-UI, 2026-10).

    Resolution mirrors the ADMIN surface (``_admin_resolve_caller``), not
    the bare ladder: an X-API-Key / Bearer presented on the request is
    authenticated HERE (the /api routes have no key middleware), and a
    key-shaped value that matches NOTHING stays anonymous - a wrong key is
    never redeemed as the browser user behind it (the same contract
    ``require_admin`` pins). A genuinely keyless request resolves through
    the full ladder (SSO bearer JWT rung -> oauth2-proxy browser rung).

    The payload previews the identity - it is NOT a grant: it answers
    "who would this request resolve as" so the UI can render the header
    chip (``Signed in as ...``) and tell an SSO visitor why self-mint will
    or will not accept them (``via``). Audit-safe by construction: the
    caller renders through ``as_audit_dict`` (class/subject/fp - never a
    raw key) and the response never says whether the caller is an ADMIN
    (an admin designation must not be probeable from an unauthenticated
    page; the Access-control panel's own calls already 401/403 loudly).
    """
    presented = _admin_presented_keys(request)
    caller = _admin_resolve_caller(request, presented)
    if caller is None:
        caller = _identity.ANONYMOUS
    # The D22 sign-in hint: when anonymous AND the SSO flow is served, the
    # header chip offers "Sign in with SSO" instead of only the key modal.
    # A config read only - no identity leak (the flow is public knowledge).
    from . import oidc_sso

    return {
        "caller": caller.as_audit_dict(),
        "via": caller.via,
        "authenticated": not caller.is_anonymous,
        "require_identity": _IdentityRequiredMiddleware._required(),
        "sso_login_available": oidc_sso.sso_enabled(),
    }


def _sample_rows_markdown(s: dict) -> str:
    """Render one sample_rows dict as compact markdown."""
    n_rows = s.get("n_rows")
    scope = (
        f"sampled {s.get('sampled_rows', 0)} of {n_rows} rows"
        if n_rows is not None
        else f"sampled {s.get('sampled_rows', 0)} rows"
    )
    if (
        s.get("profile_max_rows", 0)
        and s.get("sample_limit") == s.get("profile_max_rows")
        and n_rows != s.get("sampled_rows")
    ):
        scope += f" (capped by SQLHANDLER_PROFILE_MAX_ROWS={s.get('profile_max_rows')})"
    kind = " VIRTUAL" if s.get("virtual") else ""
    lines = [f"Sample rows: {s['table']}{kind} ({scope})", ""]

    # Fill rates: one row per column — the null story an agent needs before
    # writing filters (the same numbers the rows below were sampled from).
    lines += [
        "Fill rates (this sample):",
        "",
        "| column | type | fill % | nulls |",
        "|---|---|---|---|",
    ]
    for c in s.get("columns", []):
        lines.append(
            f"| {_md_cell(c.get('name'))} | {_md_cell(c.get('type'))} "
            f"| {_md_cell(c.get('fill_pct'))}% | {_md_cell(c.get('null_count'))} |"
        )

    rows = s.get("rows") or []
    if rows:
        cols = list(rows[0].keys())
        lines += ["", "Rows:", "", "| " + " | ".join(_md_cell(c) for c in cols) + " |"]
        lines.append("|" + "---|" * len(cols))
        for r in rows:
            lines.append("| " + " | ".join(_md_cell(r.get(c)) for c in cols) + " |")
    else:
        lines += ["", "(no rows in the sample — the table is empty, or the limit is 0)"]
    return "\n".join(lines)


def _ask_data_markdown(
    question: str,
    matches: list[dict],
    describes: dict[str, dict],
    draft: str | None,
    draft_table: str | None,
    profile: dict | None,
    follow_up: str,
    execution_state: str,
) -> str:
    """Render the ask_data answer: candidates → schema → draft → follow-up."""
    lines = [f"Question: {question}", ""]
    if not matches:
        lines += [
            "No tables matched. Try broader keywords with search_tables, or run list_tables to see everything.",
            "",
            "NOTHING WAS EXECUTED.",
        ]
        return "\n".join(lines)
    lines.append(f"Candidate tables ({len(matches)} of the data source):")
    for m in matches:
        line = f"- {m['table']} ({m['format']})"
        if m.get("description"):
            line += f" — {m['description']}"
        if m.get("matched_columns"):
            line += f" [matched columns: {', '.join(m['matched_columns'][:5])}]"
        lines.append(line)
    primary = matches[0]
    describe = describes.get(primary["table"])
    if describe:
        lines += ["", f"Schema of {primary['table']}:"]
        cols = describe.get("columns") or []
        shown = cols[: _ask_max_columns()]
        for c in shown:
            line = f"- {c.get('name')}: {c.get('type')}"
            if c.get("description"):
                line += f" — {c['description']}"
            lines.append(line)
        hidden = len(cols) - len(shown)
        if hidden > 0:
            lines.append(f"- … and {hidden} more columns (describe_table('{primary['table']}') for the rest)")
        if describe.get("description") and not primary.get("description"):
            lines.append(f"- description: {describe['description']}")
    if profile:
        lines += ["", f"Column statistics (top {_ask_max_profile_columns()}, sampled — see profile_table for all):"]
        for c in profile.get("columns", [])[: _ask_max_profile_columns()]:
            rng = ""
            if c.get("min") is not None or c.get("max") is not None:
                rng = f", range {c.get('min')} … {c.get('max')}"
            lines.append(
                f"- {c.get('name')}: null {c.get('null_pct', '?')}%, distinct≈ {c.get('approx_unique', '?')}{rng}"
            )
    lines += ["", "Drafted SQL (NOT executed — review, then run it explicitly):", "", "```sql"]
    if draft:
        lines.append(draft)
    else:
        lines.append(f"-- no draft: no table matched {question!r}")
    lines += ["```"]
    if draft_table:
        lines.append(f'Run this with run_sql(sql="…", table context: {draft_table}).')
    else:
        lines.append("Run this with run_sql after picking a table with search_tables/list_tables.")
    if profile and profile.get("n_rows") is not None:
        lines.append(
            f"Cost note: {draft_table} has {profile['n_rows']} rows (metadata count, confidence: exact); "
            "the LIMIT keeps the draft bounded."
        )
    lines += ["", f"Suggested follow-up: {follow_up}", "", execution_state]
    return "\n".join(lines)


def ask_data(question: str, execute: bool = False, *, caller=None) -> str:
    """Turn a plain-language data question into a SQL plan — never executes.

    For "how many work orders are overdue?" / "answer this question about
    the data": composes the existing discovery pieces (search_tables,
    describe_table, optional profile_table) and drafts ONE candidate SQL —
    WITHOUT executing anything. ``execute`` is accepted for call-site
    symmetry with run_sql but deliberately has no effect in this slice
    (execution stays a separate, confirmable ``run_sql`` call — the fleet's
    plan→apply separation); the footer says exactly that. If the answer
    should be a chart, run the draft, then hand the same SQL to a charting
    tool (e.g. the seaborn MCP plot tool's ``sql`` argument).

    Token-budget discipline (review §2d): candidate tables capped at 5,
    columns described at 20, profiled columns at 6; profiling only the top
    hit, only when its schema is small enough to stay inside the budget.
    """
    del execute  # symmetric arg; execution is intentionally out of this tool (see docstring)
    try:
        if not isinstance(question, str) or not question.strip():
            raise ValueError("Provide the question to plan (e.g. 'total amount by order kind').")
        handler = _handler()
        matches = handler.search_tables(question, limit=_ask_max_tables(), caller=caller)
        describes: dict[str, dict] = {}
        profile: dict | None = None
        draft: str | None = None
        draft_table: str | None = None
        follow_up = "Run the draft with run_sql, or refine the WHERE clause with real column values."
        if matches:
            # Describe the top hit (schema for the draft) and, budget-permitting,
            # profile up to 6 columns of it so the draft's filters start honest.
            top = matches[0]
            try:
                describe = handler.describe_table(top["table"], caller=caller)
                # The draft targets the SQL-addressable identifier (the same
                # registered view a run_sql would use), NOT the discovery
                # path form — see _safe_sql_target.
                describe = {**describe, "draft_target": top.get("qualified_name") or top["table"]}
                describes[top["table"]] = describe
                cols = describe.get("columns") or []
                if cols and len(cols) > _ask_max_columns():
                    cols = cols[: _ask_max_columns()]
                if cols:
                    try:
                        profile = handler.profile_table(
                            top["table"],
                            columns=[c["name"] for c in cols[: _ask_max_profile_columns()]],
                            caller=caller,
                        )
                    except Exception:
                        profile = None  # profiling is optional enrichment
                draft = _draft_sql(question, describe)
                draft_table = top["table"]
                follow_up = _suggest_follow_up(question, top, describe)
            except Exception:
                draft = None  # describe failed: the candidate list still stands
        return _ask_data_markdown(
            question.strip(),
            matches,
            describes,
            draft,
            draft_table,
            profile,
            follow_up,
            "Nothing was executed (execute is accepted for symmetry but has no effect here — "
            "run the drafted SQL with an explicit run_sql call).",
        )
    except Exception as exc:
        return _ToolError(f"Error planning question: {_errors.enrich(str(exc))}")


# ask_data token-budget discipline: the caps that keep one question's answer
# inside a model context - candidates listed, columns described per candidate
# table, columns profiled. Defaults shown; each is env-controllable.
_ASK_MAX_TABLES = 5
_ASK_MAX_COLUMNS = 20
_ASK_MAX_PROFILE_COLUMNS = 6


def _ask_cap(name: str, default: int) -> int:
    """Read one non-negative ask_data cap (garbage -> the default)."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(int(raw), 0)
    except ValueError:
        return default


def _ask_max_tables() -> int:
    return _ask_cap("SQLHANDLER_ASK_MAX_TABLES", _ASK_MAX_TABLES)


def _ask_max_columns() -> int:
    return _ask_cap("SQLHANDLER_ASK_MAX_COLUMNS", _ASK_MAX_COLUMNS)


def _ask_max_profile_columns() -> int:
    return _ask_cap("SQLHANDLER_ASK_MAX_PROFILE_COLUMNS", _ASK_MAX_PROFILE_COLUMNS)


# E_ROWS_CAPPED fix hints (rendered in the structured tail of capped results).
_ROWS_CAPPED_HINTS = [
    "The result was capped (SQLHANDLER_MAX_OUTPUT_ROWS / the requested limit) — more rows exist upstream.",
    "Narrow with WHERE filters or aggregate; raise the limit for a bounded next page.",
]


def _confidence(value: object, label: str | None) -> str:
    """Render one estimate as ``value (label)`` - never a bare number."""
    if value is None or label is None:
        return f"{value} (confidence: none)"
    return f"{value} (confidence: {label})"


def _explain_query_markdown(r: dict) -> str:
    """Render one engine.explain_query dict as compact markdown."""
    lines: list[str] = [f"Query plan estimate (NOT executed): `{r['sql']}`", ""]
    if r.get("touches_external"):
        lines.append(
            "Touches an attached external database — no lake metadata exists for it, "
            "so every count below is unknown (degraded honestly)."
        )
    tables = r.get("tables") or []
    if tables:
        lines += [
            "| table | rows | rows confidence | bytes to scan | bytes confidence | snapshot |",
            "|---|---|---|---|---|---|",
        ]
        for t in tables:
            kind = " (VIRTUAL)" if t.get("virtual") else ""
            snap = t.get("snapshot_version")
            lines.append(
                f"| {_md_cell(t['table'] + kind)} | {_md_cell(t.get('rows'))} "
                f"| {_md_cell(t.get('rows_confidence', 'none'))} "
                f"| {_md_cell(t.get('bytes_to_scan'))} "
                f"| {_md_cell(t.get('bytes_confidence', 'none'))} "
                f"| {_md_cell(snap if snap is not None else 'current')} |"
            )
        bytes_note = {"exact": "from Delta/Iceberg file metadata", "approx": "uncompressed parquet row-group totals"}
        known = {t.get("bytes_confidence") for t in tables}
        hints = [bytes_note[c] for c in ("exact", "approx") if c in known]
        if hints:
            lines.append("")
            lines.append(f"Bytes note: {'; '.join(hints)}.")
    else:
        lines.append("(no recognizable table references)")
    wc = r.get("warm_cold") or {}
    if wc:
        lines += ["", "Warm/cold (result cache):"]
        if wc.get("l1"):
            lines.append("- L1 (this replica, memory): WARM — run_sql serves it from the in-memory cache")
        else:
            lines.append("- L1 (this replica, memory): cold")
        if wc.get("l2"):
            lines.append("- L2 (shared disk): WARM — a replica already published this exact result")
        elif wc.get("l2") is False and wc.get("l1") is False:
            lines.append("- L2 (shared disk): cold (or the L2 layer is not configured)")
        bc = wc.get("block_cache")
        if bc is None:
            lines.append("- Block cache: off (n/a)")
        else:
            lines.append("- Block cache: on; per-file warmth not tracked (mixed/unknown)")
    plan = r.get("plan")
    if plan:
        summary = plan.get("summary")
        if summary:
            lines += [
                "",
                "Plan summary (DuckDB's own EXPLAIN — planning only, nothing ran):",
                f"- operators: {summary.get('operators')}, scan nodes: {summary.get('scan_nodes')}",
                (
                    f"- estimated result rows: {_confidence(summary.get('estimated_root_rows'), 'approx')}"
                    if summary.get("estimated_root_rows") is not None
                    else "- estimated result rows: unknown (confidence: none)"
                ),
                (
                    "- pushdown: filters reached the scan operator"
                    if summary.get("pushdown") is True
                    else "- pushdown: no filter observed at any scan (nothing to push, or not pushed)"
                ),
            ]
        elif plan.get("error"):
            lines += ["", f"(plan unavailable: {plan.get('error')})"]
    return "\n".join(lines)


def sample_rows(table: str, limit: int = 20, columns: str | None = None, *, caller=None) -> str:
    """Preview a table's actual rows plus per-column fill rates, in one call.

    The "what does this data look like" step before writing SQL. Use
    describe_table for types, profile_table/column_stats for full statistics —
    this shows the rows themselves. Physical
    tables read via the pyarrow profile-sampler posture (``head`` stops the
    scan early); virtual tables route through the SQL path
    (``SELECT ... LIMIT n``); attached external tables run the LIMIT
    server-side. The sample is bounded by SQLHANDLER_PROFILE_MAX_ROWS and
    the D4 limit semantics of scan_table (a negative limit resolves to the
    SQLHANDLER_MAX_ROWS cap).
    """
    try:
        handler = _handler()
        col_list = [c.strip() for c in columns.split(",") if c.strip()] if columns else None
        raw_limit = limit if isinstance(limit, int) else None
        s = handler.sample_rows(table, limit=raw_limit, columns=col_list, caller=caller)
        return _sample_rows_markdown(s)
    except Exception as exc:
        return _ToolError(f"Error sampling rows: {_errors.enrich(str(exc))}")


def explain_query(
    sql: str,
    params: object | None = None,
    version_as_of: int | None = None,
    include_plan: bool = False,
    *,
    caller=None,
) -> str:
    """Estimate one read-only query's cost WITHOUT running it.

    Returns markdown: referenced tables with metadata row counts and
    bytes-to-scan (each with a confidence label), the warm/cold band
    (L1/L2/block-cache), and — when ``include_plan`` is set — DuckDB's
    EXPLAIN (planning only; the query's data path never executes).
    Attach-DB queries degrade to confidence "none" everywhere.
    """
    try:
        if not isinstance(sql, str) or not sql.strip():
            raise ValueError("Provide the SQL to estimate (a SELECT / EXPLAIN SELECT statement).")
        r = _handler().explain_query(
            sql, params=params, version_as_of=version_as_of, include_plan=include_plan, caller=caller
        )
        return _explain_query_markdown(r)
    except Exception as exc:
        return _ToolError(f"Error explaining query: {_errors.enrich(str(exc))}")


def _draft_sql(question: str, describe: dict) -> str:
    """Draft one SELECT for a question over a described table.

    A template over the table's real columns — deliberately generic and
    deliberately NOT executed (execution stays a separate, confirmable
    run_sql call). Catalog column docs steer the default projection when
    present; otherwise the draft is a bounded preview the agent refines.
    ``describe["draft_target"]`` (set by ``ask_data`` from the search hit's
    SQL-addressable name) picks the relation; the fallback quotes whatever
    name the describe carries.
    """
    target = _safe_sql_target(describe)
    columns = [c.get("name", "") for c in describe.get("columns", []) if c.get("name")]
    selected = ", ".join(_safe_ident_col(c) for c in columns[: _ask_max_profile_columns()]) or "*"
    limit = _max_rows()
    return f"SELECT {selected} FROM {target} LIMIT {max(limit, 1)}"


def _safe_sql_target(describe: dict) -> str:
    """The SQL-addressable relation name for a draft, quoted when needed.

    DuckDB cannot reference the logical ``schema/name`` path form (that's
    the discovery key, not SQL): registered views are the qualified name
    (``schema_name``) — or the bare name when globally unique. ``ask_data``
    stamps the search hit's ``qualified_name`` into the describe as
    ``draft_target``; describe/external describes carry their own
    addressable form in ``table`` already (external qualified names are
    valid SQL).
    """
    name = str(describe.get("draft_target") or describe.get("table", ""))
    return name if name.replace("_", "").isalnum() else '"' + name.replace('"', '""') + '"'


def _safe_ident_col(name: str) -> str:
    """Quote one column identifier for the draft SQL when needed."""
    return name if name.replace("_", "").isalnum() else '"' + name.replace('"', '""') + '"'


def _suggest_follow_up(question: str, top: dict, describe: dict) -> str:
    """One concrete next step after the draft (the plan's suggested follow-up)."""
    cols = describe.get("columns") or []
    name = top.get("table", describe.get("table", ""))
    if cols:
        first = str(cols[0].get("name", ""))
        return f"Profile one column before filtering: column_stats(table='{name}', column='{first}')."
    # No columns to suggest (an empty describe). Return a real sentence: an
    # implicit None rendered "Suggested follow-up: None" to the caller
    # (audit 2026-11-12, P3).
    if name:
        return f"Inspect the table shape before filtering: describe_table(table='{name}')."
    return "List the available tables first: list_tables()."


# ---------------------------------------------------------------------------
# async query jobs (query_submit / status / result / cancel)
# ---------------------------------------------------------------------------


def _job_owner(caller) -> str | None:
    """The caller's owner scope for async query jobs (or None = unowned).

    The SAME derivation the saved-query write gate uses (saved.py):
    ``policy.owner_key(caller)`` - subject slug or key fingerprint, never a
    raw key - but only when policy enforcement is ON; enforcement off keeps
    jobs unowned and every owner-related behavior byte-identical (the
    historical shared posture). jobs.py stores what it is given and never
    derives identities itself.
    """
    if caller is not None and _policy.policy_enabled():
        return _policy.owner_key(caller)
    return None


def query_submit(
    sql: str,
    limit: int | None = None,
    params: object | None = None,
    version_as_of: int | None = None,
    *,
    caller=None,
) -> str:
    """Start a read-only query job; returns JSON with the job_id.

    The D2 read-only guard runs at SUBMIT time (a DDL submission is refused
    with the same error run_sql raises, before any job starts). The job runs
    on the same engine path as run_sql — same SQLHANDLER_QUERY_TIMEOUT
    (watchdog-enforced), same SQLHANDLER_MAX_ROWS cap, same audit. The
    registry is in-memory and bounded by SQLHANDLER_MAX_JOBS (default 8).
    """
    result = _jobs.api_job_submit(
        _handler(),
        {"sql": sql, "limit": limit, "params": params, "version_as_of": version_as_of},
        caller=caller,
        owner=_job_owner(caller),
        # Per-caller job cap: identity-keyed even when policy enforcement is
        # off (owner is policy-gated; the concurrency budget is not).
        caller_scope=_limits.gate_scope(caller),
    )
    if result.get("error"):
        raise JobError(result["error"], status=result.get("status", 429))
    return json.dumps({k: result[k] for k in ("job_id", "state", "note") if k in result})


def query_status(job_id: str, *, caller=None) -> str:
    """Poll one query job: state, elapsed, error, columns/n_rows (no rows)."""
    return json.dumps(_jobs.api_job_status(job_id, owner=_job_owner(caller)), default=str)


def query_result(job_id: str, output_format: str = "markdown", *, caller=None) -> str:
    """Fetch a finished job's result ONCE (markdown/json/csv); then freed.

    A second fetch is refused — the result is released from the registry's
    memory right after the first hand-over. Poll query_status first; a
    running job returns an error telling you to do exactly that.
    """
    arrow = _jobs.api_job_result(job_id, owner=_job_owner(caller))
    # Fetch-once: the spooled result is already freed, so a byte-budget
    # truncation here cannot offer a continuation — say so instead of a
    # resume call that could not work.
    return _arrow_to_output(arrow, max_rows=None, fmt=output_format, tool="query_result", pageable=False)


def query_cancel(job_id: str, *, caller=None) -> str:
    """Cancel a running query job (DuckDB interrupt, like the web async API)."""
    return json.dumps(_jobs.api_job_cancel(job_id, owner=_job_owner(caller)), default=str)


# ---------------------------------------------------------------------------
# saved parameterized queries (query_save / list / delete / saved)
# ---------------------------------------------------------------------------


def query_save(name, sql, params=None, description=None, request=None, *, caller=None) -> str:
    """Save a parameterized query under a name (writes are auth-gated).

    The SQL is validated at save time (parsed; SELECT-only while the MCP
    read-only mode is on) and parameters are stored as BIND params — the
    stored SQL keeps its $name / ? placeholders and is never
    string-interpolated at run time.

    ``caller`` (identity spine) is the owner scope the entry is saved under:
    under policy enforcement, listing/running is owner-scoped, so an
    unattributed save would be invisible to (or worse, visible to everyone
    instead of) its author.
    """
    entry = _saved.api_saved_save(
        {"name": name, "sql": sql, "params": params, "description": description},
        request,
        caller=caller,
    )
    return json.dumps({"saved": True, **entry}, default=str)


def query_list(*, caller=None) -> str:
    """List saved queries (name, SQL, params, description).

    ``caller`` (identity spine): owner-scoped under policy enforcement.
    """
    entries = _saved.api_saved_list(caller=caller)
    if not entries:
        return "No saved queries yet. Save one with query_save(name, sql, params)."
    lines = [f"Saved queries ({len(entries)}):"]
    for e in entries:
        line = f"  - {e['name']}: {e.get('sql', '')}"
        if e.get("params"):
            line += f" | params: {json.dumps(e['params'], default=str)}"
        if e.get("description"):
            line += f" — {e['description']}"
        lines.append(line)
    return "\n".join(lines)


def query_delete(name, request=None, *, caller=None) -> str:
    """Delete a saved query by name (writes are auth-gated)."""
    result = _saved.api_saved_delete(name, request, caller=caller)
    return f"Deleted saved query {result['deleted']!r}."


def query_saved(
    name: str,
    params: object | None = None,
    limit: int | None = None,
    output_format: str = "markdown",
    version_as_of: int | None = None,
    *,
    offset: int = 0,
    caller=None,
) -> str:
    """Run a saved query by name; call-time params override stored ones.

    Parameters travel as BIND params ($name / ?) — never string-interpolated
    into the SQL. The read-only guard is re-applied to the stored SQL at run
    time, so a hand-edited store cannot smuggle DDL past the read-only mode.
    """
    sql, merged, _entry = _saved.api_saved_run(name, {"params": params}, caller=caller)
    page_offset = _resolve_offset(offset)
    arrow = _handler().query_duckdb(
        sql,
        limit=_fetch_limit(limit, page_offset),
        params=merged,
        version_as_of=version_as_of,
        caller=caller,
    )
    return _arrow_to_output(arrow, max_rows=limit, fmt=output_format, offset=page_offset, tool="query_saved")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


# Hard cap on markdown rows returned to a client, regardless of the requested
# limit (SQLHANDLER_MAX_OUTPUT_ROWS, default 1000). Guards against a client
# asking for an unbounded result set producing a huge payload / OOM.
_MAX_OUTPUT_ROWS = 1000


def _resolve_scan_limit(limit: int | None) -> int | None:
    """Resolve a scan_table limit per decision D4 (SQLHANDLER_MAX_ROWS).

    ``None``/negative meant "whole table" historically; both resolve to the
    ``SQLHANDLER_MAX_ROWS`` cap — and the SAME resolved value (a positive
    int, or ``None`` when the cap is disabled) feeds the output layer, so
    the raw ``-1`` can never reach ``.head()`` and silently drop the last
    row (the Wave-2 defect: a 50-row table rendered 49 rows). An explicit
    positive limit is honored exactly; an explicit ``0`` stays an explicit
    empty result (the engine's ``head(0)``).
    """
    if limit is None or limit < 0:
        cap = _max_rows()
        return cap if cap > 0 else None
    return limit


try:  # optional fast renderer (pure Arrow); None = always use pandas
    from .fastrender import arrow_to_markdown_fast as _fast_markdown
except Exception:  # pragma: no cover - fastrender is pure-python and shipped
    _fast_markdown = None


#: Characters a markdown table cell must escape (audit 2026-11-12, P2).
#: A raw `|` starts a new CELL and a newline ends the ROW, so a value like
#: `x|y` silently shifts every later column — an LLM reading the table then
#: attributes a value to the wrong column. `<br>` is the table-safe newline.
_MD_PIPE = "\\|"


def _escape_markdown_cells(df):
    """Escape pipe/newline inside STRING cells of a markdown-bound frame.

    Numeric/bool/temporal columns are untouched (their repr can never contain
    a pipe), so the common path pays one dtype check per column.
    """
    try:
        import pandas as pd

        out = df.copy()
        for col in out.columns:
            series = out[col]
            if series.dtype == object or pd.api.types.is_string_dtype(series.dtype):
                out[col] = series.map(
                    lambda v: v.replace("|", _MD_PIPE).replace("\r\n", "<br>").replace("\n", "<br>").replace("\r", "<br>")
                    if isinstance(v, str)
                    else v
                )
        return out
    except Exception:  # rendering must never fail on the escape pass
        return df


def _has_timestamp_column(arrow) -> bool:
    """Timestamp columns are EXCLUDED from the fast renderer.

    fastrender's naive-timestamp formatter drops the time for a clean
    midnight ("1970-01-01") while the pandas/numpy path renders
    "1970-01-01T00:00:00.000000" - a parity break its own tests missed
    (found 2026-11-12 while wiring it). The fast path is therefore skipped for
    any table carrying a timestamp column; this predicate is pinned by a test
    so removing the exclusion is a deliberate act (fix the formatter to be
    resolution-aware first).
    """
    try:
        import pyarrow as pa

        return any(pa.types.is_timestamp(f.type) for f in arrow.schema)
    except Exception:
        return True


def _escape_markdown_arrow(arrow):
    """Escape pipe/newline in STRING columns before markdown rendering.

    Done at the ARROW level so BOTH renderers (the pure-Arrow fast path and
    the pandas/tabulate fallback) see identical, already-escaped values -
    otherwise the escape would have to be duplicated per renderer and a table
    that the fast path handles would lose it (cross-validation 2026-11-12).
    A raw pipe starts a new CELL and a newline ends the ROW, so an unescaped
    value makes an LLM read the wrong column.
    """
    try:
        import pyarrow as pa
        import pyarrow.compute as pc

        changed = False
        cols = []
        for field, col in zip(arrow.schema, arrow.columns):
            if pa.types.is_string(field.type) or pa.types.is_large_string(field.type):
                new = pc.replace_substring(col, pattern="|", replacement="\\|")
                new = pc.replace_substring(new, pattern="\r\n", replacement="<br>")
                new = pc.replace_substring(new, pattern="\n", replacement="<br>")
                new = pc.replace_substring(new, pattern="\r", replacement="<br>")
                cols.append(new)
                changed = True
            else:
                cols.append(col)
        if not changed:
            return arrow
        return pa.Table.from_arrays(cols, schema=arrow.schema)
    except Exception:  # escaping must never break rendering
        return arrow


def _arrow_to_markdown(arrow, max_rows: int | None = 100) -> str:
    """Render a pyarrow Table as a compact markdown table for an LLM."""
    try:
        raw = os.environ.get("SQLHANDLER_MAX_OUTPUT_ROWS", str(_MAX_OUTPUT_ROWS))
        try:
            cap = int(raw)
        except ValueError:
            cap = _MAX_OUTPUT_ROWS  # garbage env value: fall back to the default cap
        cap = max(cap, 0)
        if cap > 0 and max_rows is not None:
            max_rows = min(max_rows, cap)
        if cap > 0 and arrow.num_rows > cap:
            arrow = arrow.slice(0, cap)
        arrow = _escape_markdown_arrow(arrow)
        # Pure-Arrow renderer first (audit 2026-11-12: fastrender.py was dead
        # code while SCALING.md claimed it was wired). Its contract is
        # all-or-nothing: None means "this table is outside the proven parity
        # set", and we fall back to pandas/tabulate on the SAME escaped data.
        if _fast_markdown is not None and not _has_timestamp_column(arrow):
            try:
                # Boundary rule (D4) applies to the FAST path too: 0 means
                # unlimited and a negative count must never slice — the
                # renderer treats 0 as "zero rows" and would drop everything
                # (pinned by test_security::test_markdown_non_positive_max_rows
                # _never_drops_rows).
                fast = _fast_markdown(
                    arrow, max_rows=(max_rows if (max_rows is not None and max_rows > 0) else None)
                )
            except Exception:  # a renderer bug must never break a tool result
                fast = None
            if fast is not None:
                return fast
        df = arrow.to_pandas()
        # Boundary rule: only a POSITIVE max_rows may reach .head(). 0 means
        # unlimited (no head at all), and a negative count would silently
        # drop the last row (pandas head(-N) semantics) — never allowed.
        if max_rows is not None and max_rows > 0 and len(df) > max_rows:
            df = df.head(max_rows)
        return df.to_markdown(index=False)
    except Exception:
        return str(arrow)


#: Leading characters that make a spreadsheet treat a TEXT cell as a formula.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _neutralize_csv_cell(value):
    """Prefix a formula-looking TEXT cell with an apostrophe; pass others through."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def _validate_output_format(output_format: str) -> str:
    """Normalize one output_format name; ValueError names the valid set.

    Flows through each tool's catch-all, so a bad name surfaces as the
    same "Error <verb> ... {"error": {...}}" shape any other bad input
    produces (E_PARAM_INVALID - see errors.py).
    """
    fmt = str(output_format or "markdown").strip().lower()
    if fmt not in ("markdown", "json", "csv", "arrow"):
        raise ValueError(f"Unsupported output_format {fmt!r}; use 'markdown', 'json', 'csv' or 'arrow'.")
    return fmt


def _output_row_cap() -> int:
    """Hard row ceiling for one rendered result (SQLHANDLER_MAX_OUTPUT_ROWS).

    Default 1000; 0 disables the ROW ceiling (the byte budget still applies).
    A garbage value falls back to the default — an operator typo must never
    disable the bound.
    """
    raw = os.environ.get("SQLHANDLER_MAX_OUTPUT_ROWS", str(_MAX_OUTPUT_ROWS))
    try:
        cap = int(raw)
    except ValueError:
        cap = _MAX_OUTPUT_ROWS
    return max(cap, 0)


def _resolve_offset(offset) -> int:
    """Validate a continuation offset (rows to skip); ValueError names the fix."""
    if offset is None:
        return 0
    try:
        value = int(offset)
    except (TypeError, ValueError):
        raise ValueError(f"offset must be a non-negative integer, got {offset!r}.") from None
    if value < 0:
        raise ValueError(f"offset must be a non-negative integer, got {value}.")
    return value


def _fetch_limit(limit: int | None, offset: int) -> int | None:
    """Rows the engine must fetch so rows [offset, offset+limit) are available.

    A page needs the skipped rows TOO (the engine fetches a prefix, the
    renderer slices it), so the fetch grows by the offset. The engine caps the
    fetch at SQLHANDLER_MAX_ROWS, which bounds how far a result can be paged —
    the truncation marker says so explicitly when the cap is reached.
    """
    if offset <= 0:
        return limit
    if limit is not None and limit <= 0:
        return limit  # an explicit empty page fetches nothing
    cap = _max_rows()
    page = limit if limit is not None else cap
    if page <= 0:
        return limit  # row cap disabled and no explicit limit: keep it unbounded
    fetch = offset + page
    return min(fetch, cap) if cap > 0 else fetch


def _render_result_rows(
    arrow,
    fmt: str,
    *,
    truncated: bool = False,
    page: dict | None = None,
    error: dict | None = None,
) -> str:
    """Render exactly these rows in *fmt* — no caps, no notices (the body).

    JSON carries the truncation state INSIDE the payload (a trailing marker
    line would make the payload unparseable): `truncated` stays the boolean it
    always was, `page` is the same shape the markdown marker carries, and
    `error` is the pre-existing E_ROWS_CAPPED notice.
    """
    from .webui import arrow_to_ipc_text, arrow_to_payload

    if fmt == "arrow":
        return arrow_to_ipc_text(arrow)
    if fmt == "json":
        payload = arrow_to_payload(arrow)
        payload["truncated"] = bool(truncated)
        if page is not None:
            payload["page"] = page
        if error is not None:
            payload["error"] = error
        return json.dumps(payload, default=str)
    if fmt == "csv":
        import csv
        import io

        payload = arrow_to_payload(arrow)
        buf = io.StringIO()
        writer = csv.writer(buf)
        # Headers are query-derived too (a column alias can start with "=").
        writer.writerow([_neutralize_csv_cell(c) for c in payload["columns"]])
        # Spreadsheet formula injection (audit 2026-11-12, P2): a TEXT cell
        # beginning with = + - @ (or a tab/CR) is executed as a formula when
        # the CSV is opened in Excel/Sheets. A leading apostrophe is the
        # standard neutralizer and is invisible in the sheet. Non-string cells
        # (real numbers) are untouched, so `-5` stays numeric.
        writer.writerows([_neutralize_csv_cell(v) for v in row] for row in payload["rows"])
        return buf.getvalue()
    return _arrow_to_markdown(arrow, max_rows=None)


def _arrow_to_output(
    arrow,
    max_rows: int | None,
    fmt: str,
    *,
    offset: int = 0,
    tool: str = "",
    pageable: bool = True,
) -> str:
    """Render a result page: row cap, byte budget, and a pagination marker.

    Three bounds, all deterministic:

    * `SQLHANDLER_MAX_OUTPUT_ROWS` — the hard ROW ceiling (unchanged).
    * `SQLHANDLER_MAX_RESULT_BYTES` — the BYTE ceiling for the rendered page
      (limits.max_result_bytes). The page is the largest complete-row prefix
      that fits, found by binary search, so the same result + budget always
      yields the same page.
    * `offset` — the continuation cursor: rows [offset, offset+page) are
      returned, and the marker names `next_offset` plus the exact resume call.

    When rows are withheld, ONE trailing marker (a human line + one JSON line,
    the errors.py posture) states the TOTAL, the RETURNED count and how to
    fetch more — rows are never dropped silently. JSON embeds the same fields
    in its payload (`page`); arrow comment-prefixes the marker so the base64
    body still decodes.

    `pageable=False` (the fetch-once `query_result` path) reports the
    truncation with `next_offset: null` and a "resubmit narrower" hint instead
    of a continuation that cannot work.
    """
    fmt = (fmt or "markdown").strip().lower()
    # Boundary rule (decision D4): a non-positive max_rows is "unlimited",
    # never a row count — .head(-1) drops the LAST row and .head(0) drops
    # all of them, so neither may ever be applied to the rendered payload.
    if max_rows is not None and max_rows <= 0:
        max_rows = None

    # The TOTAL the marker reports: every row this call FETCHED (before the
    # offset). It is what the tool can honestly count; the upstream table may
    # hold more, and paging is how the caller reaches it.
    total_rows = arrow.num_rows
    if offset > 0:
        arrow = arrow.slice(offset) if offset < total_rows else arrow.slice(0, 0)
    available = arrow.num_rows
    # The ROW ceiling bounds the PAGE, not the offset base: paging stays
    # possible past SQLHANDLER_MAX_OUTPUT_ROWS rows. The engine's
    # SQLHANDLER_MAX_ROWS fetch cap is what bounds the reachable total.
    cap = _output_row_cap()
    if cap > 0:
        max_rows = cap if max_rows is None else min(max_rows, cap)
    requested = available if max_rows is None else min(max_rows, available)
    row_capped = cap > 0 and requested == cap and available > requested

    budget = _limits.max_result_bytes()
    # A marker is due when rows are withheld HERE (available > requested) or
    # when the page exactly filled the caller's limit — the pre-existing
    # "more rows may exist upstream" heuristic.
    page_full = max_rows is not None and requested == max_rows
    # An EMPTY page past the end (offset beyond the fetched rows) still needs
    # the marker: "0 rows here, the result had N" is the signal to stop paging.
    needs_marker = available > requested or page_full or (offset > 0 and available == 0)
    comment = "# " if fmt == "arrow" else ""
    fetch_cap = _max_rows() if _max_rows() > 0 else None

    def _marker(n: int) -> dict:
        end = offset + n
        if n <= 0 or not pageable or (fetch_cap is not None and end >= fetch_cap):
            next_offset = None
        elif available > n or page_full:
            next_offset = end
        else:
            next_offset = None
        if not pageable:
            # Fetch-once: there is no continuation to offer, so do not pretend
            # there is one — say exactly how to get the missing rows.
            hints = [
                (
                    "This result is handed over ONCE (query_result frees it): resubmit with a higher "
                    "limit, fewer columns or a narrower WHERE to get more rows."
                ),
                "Raise SQLHANDLER_MAX_RESULT_BYTES / SQLHANDLER_MAX_OUTPUT_ROWS for bigger pages.",
            ]
        else:
            hints = list(_limits.ROW_BUDGET_HINTS)
            hints.insert(
                0, "total = rows fetched by this call; keep paging until a page is shorter than the page size."
            )
            if next_offset is None and fetch_cap is not None and end >= fetch_cap:
                hints.insert(
                    0,
                    f"SQLHANDLER_MAX_ROWS ({fetch_cap}) bounds how far one result can be paged; "
                    "narrow the query (WHERE / aggregates) to reach later rows.",
                )
        return _limits.truncation_payload(
            tool=tool,
            reason="byte_budget" if n < requested else "row_budget",
            unit="rows",
            total=total_rows,
            returned=n,
            offset=offset,
            next_offset=next_offset,
            byte_limit=budget,
            fix_hints=hints,
        )

    def _capped_error() -> dict | None:
        # The pre-existing E_ROWS_CAPPED notice: rows were withheld by a row
        # limit (the output cap or the caller's limit) — unchanged semantics.
        if (row_capped or page_full) and _errors.structured_errors_enabled():
            return {"code": _errors.E_ROWS_CAPPED, "fix_hints": _ROWS_CAPPED_HINTS}
        return None

    def body(n: int) -> str:
        return _render_result_rows(arrow.slice(0, n), fmt)

    def marked(n: int) -> str:
        page = _marker(n)
        error = _capped_error()
        if fmt == "json":
            return _render_result_rows(
                arrow.slice(0, n), fmt, truncated=True, page=page[_limits.TRUNCATION_KEY], error=error
            )
        suffix = ""
        if fmt == "arrow" and row_capped:
            # The pre-existing arrow cap notice, kept byte-identical.
            suffix = "\n# rows capped at SQLHANDLER_MAX_OUTPUT_ROWS (more rows exist upstream)"
        if error is not None:
            page["error"] = error
        return body(n) + suffix + _limits.truncation_text(page, comment=comment)

    body_fn = marked if needs_marker else body
    text, _returned = _limits.fit_result(body_fn, marked, requested, budget)
    return text


# ---------------------------------------------------------------------------
# Admin API (route cores + MCP twins) — admin-designation gated
# ---------------------------------------------------------------------------

#: The 403 body every admin surface returns to an authenticated non-admin
#: (one shape everywhere: REST JSON body, MCP tool text, the UI renders it
#: verbatim).
_ADMIN_FORBIDDEN = "admin access required"


class AdminHTTPError(Exception):
    """An admin operation's refusal, carrying its HTTP status + JSON body.

    Raised by the SHARED admin cores (the REST routes and the MCP twins run
    the same code); the route wrappers translate it to a JSONResponse (via
    ``.body``, + ``.headers``), the MCP twins let it PROPAGATE to
    _dispatch_tool's catch-all — which renders ``str(this)`` as an isError
    tool result, the structured 403-shaped error the MCP contract requires
    (never a bare traceback). ``status`` is one of 400/401/403/404/409/503 —
    never 500.
    """

    def __init__(self, status: int, error: str, **extra):
        super().__init__(error)
        self.status = status
        self.body: dict = {"error": error, **extra}

    @property
    def headers(self) -> dict:
        """RFC 7235: a 401 carries WWW-Authenticate (the credential
        schemas this surface accepts — the same Bearer/X-API-Key pair the
        /mcp gate names)."""
        if self.status == 401:
            return {"WWW-Authenticate": "Bearer"}
        return {}

    def __str__(self) -> str:
        """The MCP-facing text: the human message, plus — where the CALLER
        can act on it — the machine-parseable fix_hints tail (the REST body
        stays the bare message via .body; str() exists for the tool path)."""
        message = self.args[0] if self.args else "admin error"
        if self.status == 403:
            return message + _errors.structured(
                _errors.E_PARAM_INVALID,
                [
                    "This surface is restricted to policy-designated admins (the policy document's 'admins' list).",
                    "Check whoami — an authenticated key that is not designated gets this refusal, not a retry.",
                ],
            )
        if self.status == 400:
            return message + _errors.structured(
                _errors.E_PARAM_INVALID,
                ["Fix the document and retry — the previous policy is untouched and still enforcing."],
            )
        if self.status == 404:
            return message + _errors.structured(
                _errors.E_PARAM_INVALID,
                ["List the revocable keys (and their exact fingerprints) with admin_grants."],
            )
        if self.status == 409:
            return message + _errors.structured(
                _errors.E_PARAM_INVALID,
                ["Secret-managed keys rotate via kubectl (the Secret's lifecycle) — this store cannot revoke them."],
            )
        if self.status == 503:
            return message + _errors.structured(
                _errors.E_PARAM_INVALID,
                [
                    (
                        "Configuration problem — check SQLHANDLER_ADMIN_KEYS_FILE (the keys store) and "
                        "SQLHANDLER_POLICY_FILE (the policy path) point at writable files."
                    ),
                ],
            )
        return message


def _admin_gate(caller) -> None:
    """The MCP twins' tool-level admin gate: raise (→ isError result) when
    the caller is anonymous or not designated. The REST routes run the same
    check through require_admin (which adds the 401/403 distinction)."""
    if caller is None or not _admin_keys.is_admin(caller):
        raise AdminHTTPError(403, _ADMIN_FORBIDDEN)


def _admin_presented_keys(request) -> dict[str, list[str]]:
    """ALL credential candidates on an admin route request, GROUPED BY KIND
    — because the kinds have different fallback semantics (see
    :func:`_admin_resolve_caller`):

    ``bearer``  — Authorization: Bearer tokens, plus the D21 forwarded-token
                  envelope (X-Auth-Request-Access-Token, appended AFTER any
                  explicit Bearer — ambient never outranks presented). Each
                  is AMBIGUOUS by nature: could be a fleet/minted key OR an
                  OIDC SSO token (oauth2-proxy forwards one on every
                  authenticated browser request since the parity flip).
    ``api_key`` — X-API-Key / X-API-Token. An EXPLICIT key claim: the caller
                  is asserting 'this is a key'; a wrong key claim is a hard
                  refusal, never a fallback to the browser session behind it.

    Live-seen (G2 2026-10-01): picking ONE header as 'the' credential let
    the ambient forwarded SSO token shadow a perfectly valid explicit
    X-API-Key — the panel 401'd with the correct fleet key in the field.
    """
    if request is None:
        return {"bearer": [], "api_key": []}
    try:
        headers = request.headers
    except Exception:
        return {"bearer": [], "api_key": []}
    out: dict[str, list[str]] = {"bearer": [], "api_key": []}
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            out["bearer"].append(token)
    # The D21 forwarded-token envelope (oauth2-proxy pass-access-token):
    # AMBIENT, never explicit — collected as a bearer so it gets the same
    # verified-or-decline treatment, but AFTER any Authorization Bearer
    # (explicit-over-ambient, D19) and always behind an explicit key claim
    # (the api_key branch returns before bearer candidates are consulted).
    forwarded = (headers.get("x-auth-request-access-token") or "").strip()
    if forwarded[:7].lower() == "bearer ":
        forwarded = forwarded[7:].strip()
    if forwarded and forwarded not in out["bearer"]:
        out["bearer"].append(forwarded)
    for header in ("x-api-key", "x-api-token"):
        value = (headers.get(header) or "").strip()
        if value and value not in out["api_key"]:
            out["api_key"].append(value)
    return out


def _admin_presented_key(request) -> str:
    """The FIRST credential candidate (compat shim for the single-value
    call sites/tests) — see :func:`_admin_presented_keys` for the real
    multi-credential resolution."""
    candidates = _admin_presented_keys(request)
    # The dict's two lists in order (bearer first, then api_key); a plain
    # concatenation keeps the candidate order mypy can't see behind the
    # dict[str, list[str]] index.
    ordered = candidates["bearer"] + candidates["api_key"]
    return ordered[0] if ordered else ""


def _admin_resolve_caller(request, presented: dict[str, list[str]]):
    """Resolve the Caller for an admin request, or None (anonymous).

    Credential resolution, in order (first hit wins):

    1. A presented STATIC key (MCP_API_KEYS / SQLHANDLER_API_KEYS,
       constant-time) → Caller(cls=key, key_fp=sha256-of-presentation).
    2. A minted store key via ``admin_keys.match_presentation`` (the
       presented key hashed, compared constant-time against each stored
       ``key_sha256``) → Caller(cls=key, key_fp=the stored fp).
    3. The FULL identity ladder (identity.caller_from_request_state) —
       gateway-relay attribution, the OIDC bearer-JWT rung, the D22 SSO
       session-cookie rung, and the oauth2-proxy browser rung. This is what
       lets an SSO subject in the policy's ``admins`` list administer from
       the browser with no key at all (the DECISIONS "admins: subjects
       and/or fingerprints" contract). The relay rung self-guards
       (attribution-never-authorization: it only resolves over a key-valid
       request), so step 3 can never ELEVATE an unauthenticated caller —
       it can only name an already-authenticated one.

    A key-shaped presented value that matches nothing in steps 1-2 → None
    (401), NOT a fallback to step 3 with a fabricated identity: a wrong key
    must never be redeemed as 'the browser user behind it'. A genuinely
    keyless request (SSO browser session) skips 1-2 (nothing presented) and
    resolves at step 3.

    (/api/* has NO key middleware — pinned by tests/test_require_identity.py,
    the key gate is a /mcp concept — hence the admin surface authenticates
    the presented credential itself.)
    """
    keys_env = _McpApiKeyMiddleware._keys()

    # 1) Explicit KEY claims first (X-API-Key / X-API-Token): each is tried
    #    against the static env keys and the minted store. The FIRST
    #    RECOGNIZED key wins. An UNRECOGNIZED key claim is a hard refusal —
    #    it never falls through to the identity ladder (a wrong key is never
    #    redeemed as the browser user behind it; the test pinning this is
    #    test_unrecognized_key_still_401_not_redeemed_as_browser).
    for candidate in presented["api_key"]:
        static = _identity.match_api_key(candidate, keys_env)
        if static is not None:
            return _identity.Caller(
                cls=_identity.CALLER_CLASS_KEY, subject=None, key_fp=_identity.key_fp(static), via="key"
            )
        try:
            entry = _admin_keys.match_presentation(candidate)
        except Exception:
            entry = None
        if entry is not None:
            # A self-minted key is BOUND to a store-verified subject; carry it so the admin surface, whoami and the data plane all resolve the same caller (the documented "authenticates AS that user"). Admin-minted keys have no subject and stay key-only.
            subject = str(entry.get("subject") or "") or None
            return _identity.Caller(
                cls=_identity.CALLER_CLASS_KEY, subject=subject, key_fp=entry.get("fp"), via="key"
            )
    if presented["api_key"]:
        return None  # a wrong explicit key claim — refuse, full stop

    # 2) Bearer tokens: AMBIGUOUS — fleet/minted key OR an OIDC SSO token.
    #    Try the key interpretation first (steps identical to above); if no
    #    key claims it, try the identity ladder's JWT rung (which validates
    #    iss/aud/exp via JWKS and declines silently on failure).
    for candidate in presented["bearer"]:
        static = _identity.match_api_key(candidate, keys_env)
        if static is not None:
            return _identity.Caller(
                cls=_identity.CALLER_CLASS_KEY, subject=None, key_fp=_identity.key_fp(static), via="key"
            )
        try:
            entry = _admin_keys.match_presentation(candidate)
        except Exception:
            entry = None
        if entry is not None:
            # A self-minted key is BOUND to a store-verified subject; carry it so the admin surface, whoami and the data plane all resolve the same caller (the documented "authenticates AS that user"). Admin-minted keys have no subject and stay key-only.
            subject = str(entry.get("subject") or "") or None
            return _identity.Caller(
                cls=_identity.CALLER_CLASS_KEY, subject=subject, key_fp=entry.get("fp"), via="key"
            )
    if presented["bearer"]:
        caller = _identity.caller_from_request_state(request)
        if not getattr(caller, "is_anonymous", True):
            return caller
        return None  # a Bearer that is neither a key nor a valid token

    # 3) Nothing presented — the plain SSO-browser case: the full ladder
    #    (D22 session-cookie rung → browser rung). ANONYMOUS → None (the
    #    401 contract: a credential-less caller must never probe the admins
    #    list via 403).
    caller = _identity.caller_from_request_state(request)
    if getattr(caller, "is_anonymous", True):
        return None
    return caller


#: Signature of the last logged designation diagnostic (log once per state).
_admin_designation_sig: tuple | None = None


def _warn_admin_designation_once() -> None:
    """Log ONCE per (admins, configured keys) state when key-based admin is unreachable.

    Live 2026-11-12: the policy named sha256:b1a47ad2d71c while the
    deployment's only key hashed to sha256:a56c9e0bc0cd — a rotation left
    the designation dangling and every admin request 403'd behind one
    generic string. One log line names the mismatch instead.
    """
    global _admin_designation_sig
    try:
        from .policy import policy_store

        admins = tuple(getattr(policy_store().get(), "admins", ()) or ())
        fps = tuple(sorted({_identity.key_fp(k) for k in _McpApiKeyMiddleware._keys()}))
    except Exception:
        return
    sig = (admins, fps)
    if sig == _admin_designation_sig:
        return
    _admin_designation_sig = sig
    designated_fps = tuple(sorted(a for a in admins if a.startswith("sha256:")))
    subjects = tuple(sorted(a for a in admins if not a.startswith("sha256:")))
    if not admins:
        logger.warning(
            "policy designates NO admins — the administration plane is unreachable for "
            "every caller (configured key fps: %s). Add 'subject:<name>' or "
            "'key:sha256:<12hex>' to the policy's admins list.",
            list(fps) or "(none)",
        )
    elif designated_fps and not (set(designated_fps) & set(fps)):
        logger.warning(
            "admin designation matches NO configured key: admins fps=%s, configured key "
            "fps=%s — key-based admin is unreachable%s",
            list(designated_fps),
            list(fps),
            " (subject-based admin may still work)" if subjects else "",
        )


def _admin_forbidden_reason(caller) -> str:
    """The 403 body — names the CAUSE, never the designated identities.

    Three different operator fixes used to hide behind one string ("admin
    access required"): no policy loaded, a policy with no admins entry, and
    "you are not on the list". Each now says which it is. The admins list
    itself is never echoed — a refusal must not become a probe (see
    require_admin's 401-before-403 ordering).
    """
    try:
        from .policy import policy_store

        store = policy_store()
        admins = tuple(getattr(store.get(), "admins", ()) or ())
        health = store.health()
    except Exception:
        return _ADMIN_FORBIDDEN
    if not admins:
        if health.get("broken"):
            return (
                "admin access required: the policy file is INVALID and designates no admins — "
                "fix the policy file (the deployment is failing closed)"
            )
        if health.get("loaded"):
            return (
                "admin access required: the loaded policy designates no admins — add "
                "'subject:<name>' or 'key:sha256:<12hex>' to its admins list"
            )
        if not _admin_keys.bootstrap_admin_enabled():
            return (
                "admin access required: no policy is loaded and the bootstrap fallback is "
                f"disabled ({_admin_keys.BOOTSTRAP_ADMIN_ENV}=0) — add an admins entry to the policy"
            )
        return (
            "admin access required: no policy is loaded and the bootstrap fallback needs an "
            "API key (present X-API-Key or Authorization: Bearer)"
        )
    fp = getattr(caller, "key_fp", None)
    if fp:
        return f"admin access required: key fingerprint {fp} is not in the policy's admins list"
    subject = getattr(caller, "subject", None)
    if subject:
        return f"admin access required: subject {subject!r} is not in the policy's admins list"
    return _ADMIN_FORBIDDEN


def require_admin(request) -> object:
    """The D1 admin gate: authenticate first (401), then authorize (403).

    Returns the resolved Caller on success; raises :class:`AdminHTTPError`
    otherwise. Applied to EVERY admin surface (the four REST routes via the
    webui wrappers, the four MCP twins at tool level).

    * anonymous (no credential, or one that matches nothing configured) →
      401 {"error": "unauthorized: ..."} — authentication precedes
      authorization so an anonymous caller can never probe the admins list;
    * authenticated but NOT designated (the policy's ``admins`` list of
      subjects and/or ``sha256:<12hex>`` fingerprints, read through
      ``admin_keys.is_admin`` — hot-reloaded with the policy file, and
      bootstrapped from the configured API key when NO policy is loaded) →
      403 with a CAUSE-SPECIFIC message (no policy / no admins entry / not
      on the list). The message never enumerates the admins list: a caller
      learns their own fingerprint and the category, never who IS admin.
    """
    presented = _admin_presented_keys(request)
    caller = _admin_resolve_caller(request, presented)
    if caller is None:
        # The message leads with "identity required" (the UI's Access-control
        # panel renders the refusal verbatim, and an anonymous admin-route
        # request IS an identity-required situation) + names the accepted
        # credential headers. WWW-Authenticate: Bearer rides .headers.
        raise AdminHTTPError(
            401,
            "identity required: admin access requires a valid API key "
            "(X-API-Key / Authorization: Bearer) designated in the policy's admins list",
        )
    if not _admin_keys.is_admin(caller):
        _warn_admin_designation_once()
        raise AdminHTTPError(403, _admin_forbidden_reason(caller))
    return caller


def _admin_created_by(caller) -> str:
    """The minting admin's audit-safe identity (subject, else the fp)."""
    return getattr(caller, "subject", None) or getattr(caller, "key_fp", None) or "unknown"


def _policy_atomic_write(text: str) -> None:
    """Atomically replace the policy file (temp file in the SAME directory +
    ``os.replace`` — a crash never truncates the operator's policy).

    Raises AdminHTTPError(503) when no policy file is configured or the
    path is unwritable. The temp file carries 0o600: the policy document
    names identities and grants, not secrets, but there is no reason for it
    to be group/world-readable either.
    """
    path = _policy.policy_file_path()
    if not path:
        raise AdminHTTPError(
            503, "no policy file is configured (SQLHANDLER_POLICY_FILE unset) — the policy is read-only"
        )
    target = Path(path)
    try:
        directory = target.parent if str(target.parent) else Path(".")
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".policy-", suffix=".tmp", dir=str(directory))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except AdminHTTPError:
        raise
    except OSError as exc:
        if exc.errno == errno.EROFS:
            # The live 3.9.0 deployment hit exactly this: the policy file
            # mounted from a ConfigMap (read-only filesystem) - every admin
            # write failed at the LAST moment with a raw errno string. The
            # message names BOTH remedies so the failure self-corrects:
            # claim mode (panel edits persist again) or kubectl (the
            # ConfigMap stays the source of truth).
            raise AdminHTTPError(
                503,
                f"cannot write the policy file ({path}): read-only filesystem (errno 30) — the policy is mounted read-only (ConfigMap mode); "
                "panel policy edits and key-mint grant binding CANNOT persist. Remedy: switch the chart to claim mode "
                "(security.policy.existingClaim, optionally with security.policy.seedFromConfigMap) or administer "
                "the policy via kubectl.",
            ) from exc
        raise AdminHTTPError(
            503,
            f"cannot write the policy file ({path}): {exc} (errno {exc.errno}) — check the file's directory is writable "
            "(claim mode: security.policy.existingClaim) or fix the path (SQLHANDLER_POLICY_FILE).",
        ) from exc


def _policy_assignments_view(pol) -> dict:
    """The grants view's ``assignments`` (raw keys → their glob lists).

    The RAW document's object (the compiled vocabulary is enforcement's
    business, not the admin UI's — an operator edits the same keys they
    wrote).
    """
    doc = getattr(pol, "datasets", None)
    if not isinstance(doc, dict):
        return {}
    raw = doc.get("assignments")
    return dict(raw) if isinstance(raw, dict) else {}


def _policy_groups_view(pol) -> list:
    """The grants view's ``groups`` (names only, sorted).

    The datasets form's compiled machinery (``_acl_*``) is enforcement
    detail, NOT operator-authored content — only the hand-written form's
    groups are shown (an operator editing the policy file recognizes their
    own names; the compiled ones would be noise that invites edits that
    hot-reload would then refuse).
    """
    return sorted(g for g in (getattr(pol, "groups", {}) or {}) if not str(g).startswith("_acl_"))


def _admin_secret_keys() -> list[dict]:
    """The bootstrap Secret keys as fp-only grants entries (source "secret").

    These are the keys the deployment booted with (SQLHANDLER_API_KEYS /
    MCP_API_KEYS): the store does not own them (their lifecycle is the
    Secret's — kubectl), so they are reported READ-ONLY and NOT removable.
    Only the FINGERPRINT leaves the process — never the raw value.
    """
    out: list[dict] = []
    for raw in _McpApiKeyMiddleware._keys():
        out.append(
            {
                "fp": _identity.key_fp(raw),
                "label": "bootstrap secret key",
                "created_at": None,
                "created_by": None,
                "source": "secret",
            }
        )
    return out


def _admin_grants_payload() -> dict:
    """The whole grants view (the GET route's body AND admin_grants' text).

    ``admins`` is read DEFENSIVELY (``getattr(pol, "admins", ())``): the
    field lands with the policy-side change and older snapshots of the
    module must not break the route.

    ``policy_text`` is the WHOLE authored document (the parsed policy file
    — datasets doc AND the top-level admins list, or the hand-written
    groups form) serialized as editable YAML, so the UI's policy editor
    prefills with what is actually enforcing instead of a fragment. The
    ``datasets``-only mirror stays in the payload for the older clients and
    the programmatic twins; new code should present ``policy_text``.
    """
    pol = _policy.policy_store().get()
    entries: list[dict] = []
    for e in _admin_keys.list_keys():
        # KeyEntry shapes from the store (source "file"); a defensive copy
        # so a caller mutating the payload can never touch the cache.
        entries.append(dict(e) if isinstance(e, dict) else {"fp": str(e)})
    entries.extend(_admin_secret_keys())
    authored = getattr(pol, "authored", None)
    datasets_mirror = getattr(pol, "datasets", None)
    return {
        "admins": list(getattr(pol, "admins", ()) or ()),
        "datasets": datasets_mirror,
        # The editable truth (YAML). Defensive getattr like ``admins``:
        # a Policy snapshot from before the ``authored`` field must not
        # break the route — fall back to the datasets mirror, else empty.
        "policy_text": _policy.dump_doc(authored)
        if isinstance(authored, dict)
        else (_policy.dump_doc(datasets_mirror) if isinstance(datasets_mirror, dict) else ""),
        "assignments": _policy_assignments_view(pol),
        "blocked": list((getattr(pol, "datasets", None) or {}).get("blocked") or []),
        "groups": _policy_groups_view(pol),
        "policy_hash": getattr(pol, "hash", "") or "",
        "keys": entries,
    }


def _self_mint_key(caller, label: str, assign: list[str] | None) -> dict:
    """The SELF-MINT core: an SSO-authenticated user mints a key bound to
    their own verified subject.

    Hard rules (the security posture of the whole feature):
    * JWT RUNG ONLY — ``caller.via == "jwt"`` (an SSO bearer token the
      resolver verified against the IdP's JWKS). The relay rung is
      EXCLUDED: relay attribution is header-carried and (without the HMAC
      secret configured) spoofable — a self-mint through it would mint
      another user's identity. The browser rung is excluded too (headers
      under a trust flag, not a proof of possession).
    * The subject comes from the VERIFIED token claims (the resolver's
      output), NEVER from request input — there is no parameter that could
      name another user.
    * NO WILDCARD DEFAULT — unlike the admin mint (assign omitted =
      ["*"]), a self-mint with no explicit assign records the user's
      EXISTING subject assignments from the policy; when the policy has
      none, the mint refuses with an actionable message. A self-mint must
      never be able to CREATE privileges — only to carry them into a key.
    * REVOKE-TO-ROTATE — one active self-minted key per subject by
      default (SQLHANDLER_SELF_MINT_MAX_KEYS, default 1, re-read per
      call): minting beyond the cap revokes the OLDEST self-minted key
      for that subject first (a lost key is recovered by minting again,
      never by an admin ticket).
    * The raw key is returned ONCE (same contract as the admin mint); the
      store keeps the fingerprint + the sha256 the middleware matches.

    Raises AdminHTTPError(401/403/409/503) — same envelope as the admin
    surface so the REST wrapper needs no new error shape.
    """
    subject = getattr(caller, "subject", None)
    if getattr(caller, "via", "") != "jwt":
        # THE gate (checked before the subject presence so a non-JWT caller
        # — key class has no subject, relay is spoofable, browser is
        # trust-flag headers — can never reach the mint logic): only a
        # VERIFIED SSO bearer may mint.
        raise AdminHTTPError(
            403,
            "self-mint is available only through SSO login (OIDC bearer token) — "
            "authenticate with your SSO credentials, not an API key, to mint one",
        )
    if not subject:
        raise AdminHTTPError(401, "self-mint requires an authenticated SSO identity (OIDC bearer token)")
    if _admin_keys.keys_file_path() is None:
        raise AdminHTTPError(
            503,
            "self-mint is not available: the keys store is not configured (SQLHANDLER_ADMIN_KEYS_FILE unset)",
        )
    # Per-subject key cap (revoke-to-rotate). The env is re-read per call.
    try:
        max_keys = max(1, int(os.environ.get("SQLHANDLER_SELF_MINT_MAX_KEYS", "1").strip() or "1"))
    except ValueError:
        max_keys = 1
    # INPUT VALIDATION before any store write: the self-mint cannot accept
    # custom 'assign' globs (custom-scoped keys are the admin mint's job) —
    # refusing here leaves no orphan entry to compensate for.
    if assign:
        raise AdminHTTPError(
            403,
            "self-mint cannot accept 'assign' — a minted key carries the "
            "subject's grants by name (no policy write); use the admin mint "
            "for custom-scoped keys",
        )
    raw = secrets.token_urlsafe(32)
    from .mcp_fleet_common.audit import key_fingerprint

    fp = key_fingerprint(raw)
    try:
        entry = _admin_keys.add_key(
            raw,
            label=label or f"self-mint:{subject}",
            created_by=f"subject:{subject}",
            subject=subject,
        )
    except _admin_keys.AdminKeysError as exc:
        message = str(exc)
        status = 409 if "already exists" in message else 503
        raise AdminHTTPError(status, message) from exc
    # NO POLICY WRITE (live 2026-10-05, G2: "[Errno 30] Read-only file
    # system" — the policy file is a ConfigMap mount, read-only by
    # construction). None is needed: the minted key is SUBJECT-BOUND (the
    # store entry above carries subject=), and the identity ladder
    # resolves subject-bound keys to a subject-carrying Caller — so
    # groups_for(subject, fp) falls through the (absent) fp binding to the
    # SUBJECT binding and the key inherits the human's grants BY NAME,
    # live. Grant changes (Access-control tab / policy edit) apply to the
    # key with the same hot-reload that applies to the human — no per-key
    # policy rows to maintain, no write to a read-only volume.
    _self_mint_enforce_cap(subject, max_keys, keep_fp=fp)
    _audit_admin_event(
        "selfservice.key_mint",
        fp=fp,
        subject=subject,
        by=f"subject:{subject}",
        assign=list(assign) if assign else None,
    )
    return {
        "key": raw,  # THE ONE TIME the raw key is returned.
        "fp": fp,
        "label": entry.get("label", ""),
        "subject": subject,
        "entry": entry,
    }


def _self_mint_enforce_cap(subject: str, max_keys: int, *, keep_fp: str) -> None:
    """Keep at most max_keys self-minted keys per subject (revoke-to-rotate).

    Revokes the OLDEST self-minted keys beyond the cap (created_at order),
    never the just-minted one. Best-effort: a failed revoke (unwritable
    store) logs and continues — over-cap is a hygiene issue, not a security
    one (every key still carries only the subject's own grants).
    """
    try:
        mine = [e for e in _admin_keys.list_keys() if e.get("subject") == subject and e.get("fp") != keep_fp]
        mine.sort(key=lambda e: str(e.get("created_at", "")))
        excess = mine[: max(0, len(mine) - max_keys + 1)]
        for e in excess:
            fp = str(e.get("fp", ""))
            if fp:
                _admin_keys.remove_key(fp)
                # Self-minted keys are SUBJECT-bound (admin_keys.add_key
                # records subject=) and the self-mint writes NO policy row
                # (the policy volume is read-only on real deployments) —
                # the drop is a guaranteed no-op file round-trip here. The
                # marker is the store entry's subject field: only the
                # self-mint path sets it (admin mints never do).
                if not e.get("subject"):
                    _admin_drop_assignment(fp)
                _audit_admin_event("selfservice.key_rotated_out", fp=fp, subject=subject)
    except Exception:
        logging.getLogger("sqlhandler.server").debug("self-mint cap enforcement skipped", exc_info=True)


def _self_revoke_key(caller, fp: str) -> dict:
    """A user revokes ONE OF THEIR OWN self-minted keys by fingerprint.

    Ownership is verified against the STORE's subject binding (never the
    caller's word): a subject-bound key may only be revoked by a caller
    authenticated as the same subject (JWT rung) — or by an admin (the
    existing admin revoke surface covers those). Unknown/foreign fps get
    the same 404-shaped answer (no existence leak).
    """
    subject = getattr(caller, "subject", None)
    if not subject or getattr(caller, "via", "") != "jwt":
        raise AdminHTTPError(403, "self-service revoke requires SSO authentication (OIDC bearer token)")
    entry = next(
        (e for e in _admin_keys.list_keys() if e.get("fp") == str(fp or "").strip()),
        None,
    )
    if entry is None or entry.get("subject") != subject:
        raise AdminHTTPError(404, f"no self-minted key with fingerprint {fp}")
    _admin_keys.remove_key(str(entry["fp"]))
    # Self-minted keys are SUBJECT-bound and have NO policy row (the
    # self-mint writes none — read-only policy volume): the drop would be
    # a guaranteed no-op round-trip. The entry's subject field is the
    # self-minted marker (admin mints never set it). Behavior for
    # admin-minted entries is unchanged.
    if not entry.get("subject"):
        _admin_drop_assignment(str(entry["fp"]))
    _audit_admin_event("selfservice.key_revoke", fp=str(entry["fp"]), subject=subject)
    return {"removed": str(entry["fp"])}


def _admin_users_payload() -> dict:
    """The Users-tab view: every subject the system knows, with grants,
    keys, and last-seen — the admin grants BY NAME from here.

    Subjects come from three unions: policy ``subject:`` assignments (the
    grants that exist), subject-bound minted keys (the users who hold a
    key), and the audit log (last-seen activity per subject). Last-seen
    scans the audit JSONL tail (bounded — the last _USERS_SCAN_LINES
    lines) for events carrying a subject; never the whole file.
    """
    pol = _policy.policy_store().get()
    datasets_doc = getattr(pol, "datasets", None) or {}
    raw_assignments = (datasets_doc.get("assignments") if isinstance(datasets_doc, dict) else None) or {}

    users: dict[str, dict] = {}

    def _ensure(name: str) -> dict:
        return users.setdefault(name, {"subject": name, "grants": [], "keys": [], "last_seen": None})

    # 1) policy assignments — the authoritative grants (name-spelled rows)
    for ident, globs in raw_assignments.items():
        ident = str(ident)
        if ident.startswith("subject:"):
            _ensure(ident[len("subject:") :])["grants"] = list(globs or [])

    # 2) subject-bound minted keys
    for e in _admin_keys.list_keys():
        s = e.get("subject")
        if not s:
            continue
        _ensure(str(s))["keys"].append(
            {
                "fp": e.get("fp"),
                "label": e.get("label", ""),
                "created_at": e.get("created_at"),
                "source": e.get("source", "file"),
            }
        )

    # 3) last-seen from the audit tail (bounded scan, best-effort)
    tail = _audit_subject_last_seen()
    for name, ts in tail.items():
        if name in users:
            users[name]["last_seen"] = ts

    return {
        "users": sorted(users.values(), key=lambda u: u["subject"]),
        "admins": list(getattr(pol, "admins", ()) or ()),
        "policy_hash": getattr(pol, "hash", "") or "",
    }


#: The audit-tail bound for the Users view (last-seen is a convenience, not
#: a query engine — a bounded read keeps the admin route O(1)-ish on any
#: log size).
_USERS_SCAN_LINES = 5000


def _audit_subject_last_seen() -> dict[str, str]:
    """subject -> last ISO ts from the audit log's tail (bounded, silent)."""
    path = observability.audit_log_path()
    if not path:
        return {}
    last: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()[-_USERS_SCAN_LINES:]
    except OSError:
        return {}
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        subject = rec.get("subject")
        ts = rec.get("ts")
        if subject and ts and isinstance(subject, str):
            prev = last.get(subject)
            if prev is None or str(ts) >= prev:
                last[subject] = str(ts)
    return last


def _admin_assign_user_grants(caller, subject: str, globs: list) -> dict:
    """Grant (or replace) one subject's dataset globs BY NAME — the
    admin-panel Users action.

    Merges ``{f"subject:{subject}": globs}`` into the policy's
    datasets.assignments, validates the WHOLE document first (a bad merge
    never lands), and hot-reloads. Empty globs DROPS the subject's row
    (revoke-all). The subject name is sanitized (no control chars) and the
    document round-trips through the SAME validation the PUT route uses.
    """
    subject = str(subject or "").strip()
    if not subject or any(c in subject for c in "\r\n\t"):
        raise AdminHTTPError(400, "provide a valid subject name")
    if not isinstance(globs, list) or any(not isinstance(g, str) for g in globs):
        raise AdminHTTPError(400, "'globs' must be a list of dataset glob strings (empty list revokes all)")
    cleaned = [g.strip() for g in globs if g.strip()]
    path = _policy.policy_file_path()
    if not path:
        raise AdminHTTPError(503, "no policy file is configured (SQLHANDLER_POLICY_FILE unset) — grants are read-only")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise AdminHTTPError(503, f"cannot read the policy file ({path}): {exc}") from exc
    data = _admin_validate_policy_text(text)
    doc = data.get("datasets")
    if not isinstance(doc, dict):
        raise AdminHTTPError(503, "grants live in the datasets policy form — this deployment uses the group form")
    assignments = doc.get("assignments")
    if not isinstance(assignments, dict):
        assignments = {}
        doc["assignments"] = assignments
    if cleaned:
        assignments[f"subject:{subject}"] = cleaned
    else:
        assignments.pop(f"subject:{subject}", None)
        assignments.pop(subject, None)
    _admin_write_policy(json.dumps(data, indent=2))
    _audit_admin_event(
        "admin.user_grants",
        subject=subject,
        by=_admin_created_by(caller),
        globs=cleaned or None,
    )
    pol = _policy.policy_store().get()
    return {"subject": subject, "grants": cleaned, "policy_hash": getattr(pol, "hash", "") or ""}


def _admin_keys_list_for_subject(caller) -> dict:
    """The self-service key view: the CALLER'S OWN subject-bound keys.

    JWT-rung only (same posture as the mint). Returns the caller's keys
    (fp/label/created_at — never any key material) so the UI can offer
    revoke-to-rotate without an admin.
    """
    subject = getattr(caller, "subject", None)
    if not subject or getattr(caller, "via", "") != "jwt":
        raise AdminHTTPError(403, "self-service keys require SSO authentication (OIDC bearer token)")
    mine = [
        {
            "fp": e.get("fp"),
            "label": e.get("label", ""),
            "created_at": e.get("created_at"),
        }
        for e in _admin_keys.list_keys()
        if e.get("subject") == subject
    ]
    return {"subject": subject, "keys": sorted(mine, key=lambda k: str(k.get("created_at", "")))}


def _admin_validate_policy_text(text: str) -> dict:
    """FULLY validate a policy document WITHOUT writing it.

    ``_parse_text`` only decodes (JSON/YAML → dict); the deep validation
    (glob shapes, fp formats, mutual exclusion, admins entries) lives in
    ``load_policy`` — so validation goes through the loader on a THROWAWAY
    temp file: a PolicyError → 400 with the loader's message, the previous
    policy file untouched. Returns the parsed document.
    """
    tmp = None
    try:
        data = _policy._parse_text(text, "admin policy set")  # decode
        fd, tmp = tempfile.mkstemp(prefix=".policy-validate-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        _policy.load_policy(tmp)  # the FULL validation (globs, fps, exclusion)
    except _policy.PolicyError as exc:
        raise AdminHTTPError(400, str(exc)) from exc
    except OSError as exc:
        raise AdminHTTPError(400, f"policy document could not be validated: {exc}") from exc
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return data


def _admin_write_policy(text: str) -> dict:
    """Validate + atomically write + hot-reload the policy file.

    The shared PUT/admin_policy_set path: validation runs FIRST (a bad
    document never touches the file — PolicyError → 400, previous policy
    keeps enforcing), then the atomic replace, then the store is re-read
    (mtime hot-reload picks it up; the response returns the new hash).
    """
    _admin_validate_policy_text(text)
    _policy_atomic_write(text)
    # Force the reload (the mtime granularity on fast filesystems can hide
    # a same-second rewrite from get()'s stat signature — one explicit
    # load makes the response's hash the WRITTEN truth).
    path = _policy.policy_file_path()
    pol = _policy.load_policy(path) if path else _policy.Policy()
    store = _policy.policy_store()
    with store._lock:
        store._policy = pol
        st = os.stat(path) if path else None
        # Explicit guard rather than a one-line conditional: the tuple
        # literal would otherwise carry `path`'s Optional into a
        # tuple[str, float, int] slot.
        if st is not None and path is not None:
            store._stat = (path, st.st_mtime, st.st_size)
        else:
            store._stat = None
        store._broken_since = None
    return {"ok": True, "policy_hash": pol.hash, "admins": list(getattr(pol, "admins", ()) or ())}


def _admin_assignments_doc(pol) -> dict | None:
    """The current policy document's ``datasets`` doc, or None (groups form)."""
    doc = getattr(pol, "datasets", None)
    return doc if isinstance(doc, dict) else None


def _admin_drop_assignment(fp: str) -> bool:
    """Remove one fp's assignment from the policy document (if present).

    Atomic; returns True when an entry was dropped. A missing entry is NOT
    an error (the key may never have had one; the binding and the store
    entry are removed independently so neither orphan can block the other).
    """
    path = _policy.policy_file_path()
    if not path:
        return False
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return False
    try:
        data = _admin_validate_policy_text(text)
    except AdminHTTPError:
        return False
    doc = data.get("datasets")
    if not isinstance(doc, dict):
        # Groups form: drop the fp from the top-level key_fps map instead.
        key_fps = data.get("key_fps")
        if not isinstance(key_fps, dict):
            return False
        dropped_kf = False
        for key in [k for k in key_fps if _assignment_fp(k) == fp]:
            del key_fps[key]
            dropped_kf = True
        if not dropped_kf:
            return False
        _policy_atomic_write(json.dumps(data, indent=2, sort_keys=True) + "\n")
        return True
    assignments = doc.get("assignments")
    if not isinstance(assignments, dict):
        return False
    dropped = False
    for key in [k for k in assignments if _assignment_fp(k) == fp]:
        del assignments[key]
        dropped = True
    if not dropped:
        return False
    _policy_atomic_write(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return True


def _assignment_fp(key: str) -> str:
    """The bare fp an assignments key binds — the loader's EXACT spelling.

    Normalization must match policy.py's loader (strip FIRST, then
    removeprefix, then strip): the loader strips the whole key before the
    "key:" prefix comes off, so " key:sha256:X " and "key: sha256:X "
    compile to the same fp. removeprefix-then-strip (the old spelling)
    missed both, and a drop/merge keyed on it left padded bindings behind
    (revoke removed nothing) or bound the same fp under two spellings
    (the loader then refuses the whole file: "one fingerprint, one
    binding").
    """
    return key.strip().removeprefix("key:").strip()


def _admin_grants_text() -> str:
    """The grants view as the MCP tool text (stable JSON, no raw keys)."""
    return json.dumps(_admin_grants_payload(), indent=2, default=str)


def _audit_admin_event(event: str, **fields) -> None:
    """One audit line for an admin mutation (best-effort, never raises).

    Same JSONL trail as observability.audit_query (event/ts/pod) with the
    event named for the action and the RAW KEY NEVER included — the mint
    event carries the fingerprint only (the raw key exists in exactly one
    place: the mint response body).
    """
    path = observability.audit_log_path()
    if not path:
        return
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        "pod": os.environ.get("SQLHANDLER_POD_NAME") or os.environ.get("HOSTNAME") or None,
        **fields,
    }
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except Exception:
        logging.getLogger("sqlhandler.server").debug("admin audit line skipped", exc_info=True)


def admin_grants(*, caller=None) -> str:
    """MCP twin of GET /api/admin/grants (admin-gated at the tool level).

    Returns the whole grants view: the designated admins, the raw datasets
    document (or null), policy_text (the WHOLE authored policy document as
    YAML — feeds admin_policy_set back verbatim), the assignments map, the
    blocked globs, the group names, the policy hash, and every key (minted:
    full KeyEntry; Secret keys: fp-only, source "secret", not removable).

    The gate raises AdminHTTPError — _dispatch_tool's catch-all renders it
    (via __str__) as the structured 403-shaped isError result. NEVER a bare
    exception traceback, never a silent empty view.
    """
    _admin_gate(caller)
    try:
        return _admin_grants_text()
    except AdminHTTPError:
        raise
    except Exception as exc:
        return _ToolError(f"Error reading grants: {_errors.enrich(str(exc))}")


def admin_policy_set(policy: str, *, caller=None) -> str:
    """MCP twin of PUT /api/admin/policy (admin-gated at the tool level).

    ``policy`` is the FULL policy document as a JSON or YAML string (the
    YAML admin_grants' policy_text serves round-trips as-is). Validated
    first (an invalid document → the loader's message as an isError result,
    the previous policy untouched and enforcing); written atomically; the
    hot-reload picks it up. Returns the new policy hash.
    """
    _admin_gate(caller)
    try:
        result = _admin_write_policy(str(policy))
        _audit_admin_event("admin.policy_set", policy_hash=result["policy_hash"], by=_admin_created_by(caller))
        return json.dumps(result, indent=2)
    except AdminHTTPError:
        raise  # __str__ carries the structured fix_hints (dispatcher renders)
    except Exception as exc:
        return _ToolError(f"Error setting policy: {_errors.enrich(str(exc))}")


def admin_key_mint(label=None, assign=None, *, caller=None) -> str:
    """MCP twin of POST /api/admin/keys (admin-gated at the tool level).

    Mints one key; the raw key is in this response ONCE and nowhere else
    (the store keeps the fingerprint + the full sha256 the middleware
    matches against — never the raw). ``assign`` is the optional glob list
    bound into the policy's datasets.assignments (omitted = ["*"]).
    """
    _admin_gate(caller)
    try:
        result = _admin_mint_key(
            str(label) if label else "",
            [str(g).strip() for g in assign if str(g).strip()] if isinstance(assign, list) else None,
            _admin_created_by(caller),
        )
        return json.dumps(result, indent=2)
    except AdminHTTPError:
        raise
    except Exception as exc:
        return _ToolError(f"Error minting key: {_errors.enrich(str(exc))}")


def admin_key_revoke(fp: str, *, caller=None) -> str:
    """MCP twin of DELETE /api/admin/keys/{fp} (admin-gated at the tool level).

    Removes the store key AND its assignment entry. A Secret-managed fp is
    refused (409-shaped error text — the Secret's lifecycle owns it); an
    unknown fp is 404-shaped text.
    """
    _admin_gate(caller)
    try:
        result = _admin_revoke_key(str(fp or "").strip(), _admin_created_by(caller))
        return json.dumps(result, indent=2)
    except AdminHTTPError:
        raise
    except Exception as exc:
        return _ToolError(f"Error revoking key: {_errors.enrich(str(exc))}")


def _admin_mint_key(label: str, assign: list[str] | None, created_by: str) -> dict:
    """The shared mint core (POST route + admin_key_mint twin).

    secrets.token_urlsafe(32) → fingerprint via the audit layer's
    key_fingerprint (the SAME formula the auth layer matches with) →
    add_key (fp-unique; AdminKeysError → 409 dup / 503 unconfigured or
    unwritable) → the assignment merged into the policy document (datasets
    form required — refusal otherwise) → the response carries the raw key
    ONCE. The audit line carries the FINGERPRINT, never the raw.
    """
    raw = secrets.token_urlsafe(32)
    from .mcp_fleet_common.audit import key_fingerprint

    fp = key_fingerprint(raw)
    if _admin_keys.keys_file_path() is None:
        raise AdminHTTPError(
            503,
            "admin keys store not configured (SQLHANDLER_ADMIN_KEYS_FILE unset) — the key cannot be stored",
        )
    try:
        entry = _admin_keys.add_key(raw, label=label, created_by=created_by)
    except _admin_keys.AdminKeysError as exc:
        message = str(exc)
        status = 409 if "already exists" in message else 503
        raise AdminHTTPError(status, message) from exc
    # The assignment is ALWAYS recorded (omitted assign = ["*"], the
    # mint_key.py convention): a key minted with no grant is a trap for the
    # next reader. The merge may REFUSE (groups form / no policy file) —
    # the compensating remove below keeps the store from stranding a
    # minted-but-never-granted key.
    try:
        merged = _admin_merge_assignment_with_fp(fp, assign if assign else ["*"])
    except AdminHTTPError:
        try:
            _admin_keys.remove_key(fp)
        except Exception:
            pass
        raise
    _audit_admin_event("admin.key_mint", fp=fp, label=label, by=created_by, assign=list(assign) if assign else ["*"])
    # The merge returns an UNAMBIGUOUS binding shape in both branches —
    # {"form": "datasets", "assignments": {fp: globs}} vs {"form": "groups",
    # "key_fps": {...}, "bound": {fp: groups}}. Dispatching on "form" (F3)
    # replaces the old presence-of-"assignments" sniff, which inverted for
    # the datasets merge ({fp: [globs]} has no "assignments" key and fell to
    # the groups arm, reporting an empty binding). "assignment" always
    # reflects what was ACTUALLY WRITTEN (F4): for groups form that is the
    # resolved group list (assign ["*"] binds default_group there), not the
    # authored ["*"] the datasets vocabulary would misread.
    binding = {
        "form": merged["form"],
        "assignments": merged.get("assignments", {}),
        "key_fps": merged.get("key_fps", {}),
    }
    return {
        "key": raw,  # THE ONE TIME the raw key is returned — store it now.
        "fp": fp,
        "label": label,
        "form": merged["form"],
        "assignment": merged.get("assignments") or merged.get("bound", {}),
        "binding": binding,
        "entry": entry,
    }


def _admin_merged_policy_write(data: dict) -> None:
    """Serialize the MERGED document, validate it, then write it (F2).

    The pre-merge validation sees the file AS IT WAS; the merge edits
    data in place, so only the merged text can prove the write is
    loadable. A padded assignment key (" key:sha256:X ") survives the
    pre-merge load but collides with a bare-fp merge — validating only
    the pre-merge text let the mint write both spellings and load_policy
    then refused the WHOLE file ("binds X twice") at next restart: a
    201 response that bricked the ACL. Same discipline as
    _admin_write_policy: validate the exact planned bytes first.
    PolicyError → AdminHTTPError(503) so the mint core's compensating
    remove_key keeps the store clean (no minted-but-never-granted key).
    """
    serialized = json.dumps(data, indent=2, sort_keys=True) + "\n"
    try:
        _admin_validate_policy_text(serialized)
    except AdminHTTPError as exc:
        # 503, not the validator's 400: the request input was fine —
        # the FILE around it is what refuses to hold the merged doc.
        raise AdminHTTPError(503, f"merged policy document would not load: {exc}") from exc
    _policy_atomic_write(serialized)


def _admin_merge_assignment_with_fp(fp: str, globs: list[str]) -> dict:
    """The assignment merge for the mint path (fp in hand — no round-trip).

    Reads the policy FILE (the authored truth, not the compiled Policy),
merges ``{fp: globs}`` into ``datasets.assignments`` (or ``{fp: groups}``
    into the top-level ``key_fps`` for the groups form), then writes the
    whole document back atomically — AFTER revalidating the MERGED text
    (_admin_merged_policy_write; the pre-merge validation sees only the
    file AS IT WAS). Returns an unambiguous shape in BOTH branches (F3):
    {"form": "datasets", "assignments": {fp: globs}} vs {"form": "groups",
    "key_fps": {...}, "bound": {fp: groups}} — callers dispatch on "form".

    503 "bind via the policy form when a datasets doc is absent" when the
    file uses the hand-written groups form: silently creating a datasets
    doc would make the file carry BOTH forms and the loader refuses that
    on principle (mutual exclusion) — the operator binds by hand there.
    503 when no policy file is configured (assignments are file content).
    """
    path = _policy.policy_file_path()
    if not path:
        raise AdminHTTPError(
            503, "no policy file is configured (SQLHANDLER_POLICY_FILE unset) — cannot record the assignment"
        )
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise AdminHTTPError(503, f"cannot read the policy file ({path}): {exc}") from exc
    data = _admin_validate_policy_text(text)
    doc = data.get("datasets")
    if not isinstance(doc, dict):
        # GROUPS-FORM BINDING. The hand-written groups shape has no
        # datasets doc, and silently creating one is refused on principle
        # (mutual exclusion). The fp binding that form DOES offer is the
        # top-level ``key_fps`` map (policy.py: direct fp binding, the
        # FIRST resolution in groups_for()) — so the mint binds there:
        # assign globs are datasets-form vocabulary, so a groups-form
        # mint ignores them and maps the key to the groups NAMED here,
        # defaulting to the policy's default_group (the same grant an
        # unbound key would drift to — but pinned, so a later
        # default_group change does not move this key).
        groups = data.get("groups")
        if not isinstance(groups, dict) or not groups:
            raise AdminHTTPError(
            503,
            "cannot bind: the policy defines no groups (neither a datasets doc nor a groups doc to bind into)",
        )
        policy_groups = data.get("default_group")
        # ["*"] is the datasets-form "global" convention the mint core sends
        # for an omitted assign (server.py: assign if assign else ["*"]) —
        # NOT a group name. In groups form it means "no explicit assign":
        # fall to the policy's default_group (a pinned version of the grant
        # an unbound key would drift to).
        explicit = [str(g).strip() for g in (globs or []) if str(g).strip() and str(g).strip() != "*"]
        target = explicit or (
            [policy_groups] if isinstance(policy_groups, str) and policy_groups.strip() else []
        )
        undefined = [g for g in target if g not in groups]
        if undefined:
            raise AdminHTTPError(
                400,
                f"assign references undefined group(s) {undefined} — the policy defines: {sorted(groups)}",
            )
        if not target:
            raise AdminHTTPError(
                400,
                "no group to bind: pass assign naming defined group(s), or set default_group in the policy",
            )
        key_fps = data.get("key_fps")
        if not isinstance(key_fps, dict):
            key_fps = {}
            data["key_fps"] = key_fps
        # One fp, one binding: any prior entry for this fp (either spelling)
        # is REPLACED — the fresh mint defines the grant.
        for k in [k for k in key_fps if _assignment_fp(k) == fp]:
            del key_fps[k]
        key_fps[fp] = target
        _admin_merged_policy_write(data)
        # F3: the two binding vocabularies get UNAMBIGUOUS shapes — the
        # caller dispatches on "form", never on the presence of a key.
        return {"form": "groups", "key_fps": dict(key_fps), "bound": {fp: list(target)}}
    assignments = doc.get("assignments")
    if not isinstance(assignments, dict):
        assignments = {}
        doc["assignments"] = assignments
    # One fp, one binding: an existing entry for the same fp (either
    # spelling) is REPLACED — the fresh mint defines the grant.
    normalized = {_assignment_fp(k): k for k in assignments}
    existing_key = normalized.get(fp)
    if existing_key:
        del assignments[existing_key]
    assignments[fp] = list(globs) if globs else ["*"]
    doc["assignments"] = assignments
    _admin_merged_policy_write(data)
    # F3: datasets form — same unambiguous contract as the groups branch.
    return {"form": "datasets", "assignments": {fp: list(assignments[fp])}}


def _admin_revoke_key(fp: str, by: str = "") -> dict:
    """The shared revoke core (DELETE route + admin_key_revoke twin).

    Secret-managed fps are refused (409 — the Secret's lifecycle owns
    them); unknown fps 404; a store hit removes the entry AND its policy
    assignment (dropping the assignment alone would leave a dead binding;
    dropping the key alone would leave an orphan grant).
    """
    if not fp:
        raise AdminHTTPError(400, "provide the key fingerprint to revoke (sha256:<12hex>)")
    secret_fps = {e["fp"] for e in _admin_secret_keys()}
    if fp in secret_fps:
        raise AdminHTTPError(409, "Secret-managed key — revoke via kubectl (the Secret's lifecycle)")
    # DROP THE ASSIGNMENT FIRST (audit 2026-10-20, defect 3a): the old order
    # removed the store key, THEN tried the policy write — a read-only policy
    # (the g2 ConfigMap-mount reality) raised 503 AFTER the key was gone,
    # leaving the grant orphaned in the file while the operator stared at an
    # error. Policy-write-first means a refusal leaves BOTH halves intact
    # (the key still authenticates; nothing partial), and a success path
    # where only the store write could subsequently fail — recoverable by
    # re-running the revoke (idempotent: the assignment is already gone,
    # remove_key on a missing fp 404s but the binding is clean).
    assignment_removed = _admin_drop_assignment(fp)
    removed = _admin_keys.remove_key(fp)
    if not removed:
        # remove_key returns False for BOTH an unknown fp and a disabled
        # store; with no store configured the whole surface is moot and the
        # fp cannot have been a file key — same 404, honest message. NOTE:
        # reaching here AFTER a successful drop means the policy binding
        # named an fp with no store entry (an orphan from the pre-fix era) —
        # the drop was the right thing; report the 404 as-is.
        raise AdminHTTPError(404, f"no minted key with fingerprint {fp}")
    _audit_admin_event("admin.key_revoke", fp=fp, by=by or None)
    return {"removed": fp, "assignment_removed": bool(assignment_removed)}


#: Process start time (wall anchor) for the /metrics uptime header.
_START_TIME = time.time()

class _ApiTokenMiddleware:
    """ASGI middleware: require a shared token on every /api/* request.

    Accepts the token via Authorization: Bearer, X-API-Token or X-API-Key
    (F4, 2026-11-12: the UI's key widget sends X-API-Key); EVERY presented
    claim is tried, constant-time per configured token
    (observability.token_matches). SQLHANDLER_API_TOKEN may be a
    COMMA-SEPARATED LIST — the chart can wire the same rotation-list
    Secret shape as MCP_API_KEYS. The token protects the JSON API on
    deployments without gateway auth; the MCP endpoint and the UI stay
    governed by their own layers.
    """

    def __init__(self, app, token: str):
        self.app = app
        # Comma-separated token LIST (rotation story): empty entries are
        # dropped; an EMPTY list is reachable only via a comma/whitespace-only
        # env, which _build_http_app already declines to install (strips to
        # "" first).
        self.tokens = tuple(t.strip() for t in (token or "").split(",") if t.strip())

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "").startswith("/api"):
            # D19 parity: collect EVERY presented claim — explicit
            # X-API-Key/X-API-Token and the ambient Bearer — so a relay's
            # server-level Bearer cannot shadow a valid per-request key
            # riding the same request, and the UI's X-API-Key works.
            claims: list[str] = []
            for k, v in scope.get("headers", []):
                lk = k.lower() if isinstance(k, bytes) else k
                if lk in (b"x-api-key", b"x-api-token"):
                    value = v.decode("latin-1").strip()
                    if value and value not in claims:
                        claims.append(value)
                elif lk == b"authorization":
                    scheme, _, token = v.decode("latin-1").partition(" ")
                    if scheme.lower() == "bearer":
                        value = token.strip()
                        if value and value not in claims:
                            claims.append(value)
            ok = any(
                observability.token_matches(provided, candidate)
                for provided in claims
                for candidate in self.tokens
            )
            if not ok:
                resp = JSONResponse({"error": "Unauthorized: missing or invalid API token."}, status_code=401)
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)



def _keys_store_state() -> str:
    """The keys store state: "disabled" | "ok" | "empty" | "unreadable".

    Thin alias for admin_keys.store_state() (the P1-4 auth-gate contract):
    the /mcp gate arms on CONFIGURED (state != "disabled") and fails closed
    (503) on "unreadable" — never on the store's SIZE.
    """
    return _admin_keys.store_state()


class _McpApiKeyMiddleware:
    """ASGI middleware: require an API key on every /mcp request (OPTIONAL).

    Fleet pattern (pcai_utils/mcp_auth.py) — the fleet mcp_auth module is NOT
    importable from this repo (it lives in pcai_utils, hardlink-meshed across
    mcp_servers/*); the copy stays inline and pins its behavior in
    tests/test_mcp_auth.py. The identity spine (sqlhandler.identity) consumes
    its per-request fingerprint recording below — semantics unchanged.

    Semantics (fleet decision 2026-09 — SQL is OPTIONAL-auth): when neither
    MCP_API_KEYS (the fleet-universal var) nor SQLHANDLER_API_KEYS is set,
    /mcp passes through exactly as before (dev/gateway-only deployments);
    when either IS set, a valid key is required — Bearer or X-API-Key, all
    comparisons constant-time, comma-separated keys = the rotation story.
    The env is re-read per request, so a Secret rotation reaches a running
    pod without a restart. /api/* keeps its own _ApiTokenMiddleware; /ui,
    /health, /ready and /metrics are unaffected.

    Keys file UNION (SQLHANDLER_ADMIN_KEYS_FILE): ``_keys()`` stays
    env-only (it feeds /metrics auth and the static-key-vs-JWT check);
    the union lives in ``__call__`` — a minted store key is authenticated
    via ``admin_keys.match_presentation`` (the presented key is hashed and
    compared constant-time against each stored ``key_sha256``; the raw key
    is never stored or logged). ENV-FIRST precedence: the env keys are
    tried first, and a value present in both is authenticated by the env
    path (a static key wins its own fingerprint). A store match records
    the minted entry's fingerprint into ``scope["state"]`` exactly like an
    env match, so the identity spine is unchanged (key-class caller, same
    fp vocabulary). The gate ARMS on the union: env keys alone (exactly as
    before) OR a CONFIGURED store — P1-4 fail-closed (2026-11-12 audit):
    an EMPTY store (the last key was revoked) still arms the gate (401 for
    keyless callers). An UNREADABLE store fails CLOSED with 503 — unless
    env keys are configured, in which case they still authenticate (they
    live in the process environment, not the store) and only the
    unverifiable minted keys are refused (401). Only a disabled store (no
    keys file) leaves arming to the env keys / openMode escape. When the
    store is disabled the match is a cheap no-op and behavior is
    byte-identical to the env-only days.

    Identity spine (additive, behavior-neutral): when a key MATCHES, its
    fingerprint (``sha256:<12hex>`` — never the key) is recorded into
    ``scope["state"]["sqlhandler.key_fp"]`` for _CallerIdentityMiddleware
    (which sits INSIDE this one) and the audit/metrics layer. Same envs,
    headers, constant-time compare, fail-open-when-unset posture —
    the mcp-fleet-api-key experience is unchanged (hard constraint).
    """

    _ENV_NAMES = ("MCP_API_KEYS", "SQLHANDLER_API_KEYS")

    #: The scope["state"] slot carrying the matched key's fingerprint.
    KEY_FP_STATE = "sqlhandler.key_fp"

    #: The scope["state"] slot carrying a SUBJECT-BOUND key's subject
    #: (self-minted keys only — the SSO user the key acts as).
    KEY_SUBJECT_STATE = "sqlhandler.key_subject"

    def __init__(self, app):
        self.app = app

    @staticmethod
    def _keys() -> list:
        keys: list = []
        for name in _McpApiKeyMiddleware._ENV_NAMES:
            for k in os.environ.get(name, "").split(","):
                k = k.strip()
                if k and k not in keys:
                    keys.append(k)
        return keys

    #: Once-per-process ERROR flag: a configured-but-unreadable keys store
    #: is a deploy-level fault; without env keys the gate fails closed
    #: (503) until fixed, with env keys it degrades to env-only auth.
    _store_unreadable_logged = False

    @classmethod
    def _log_store_unreadable(cls, env_keys_present: bool) -> None:
        if not cls._store_unreadable_logged:
            cls._store_unreadable_logged = True
            log = logging.getLogger("sqlhandler.server")
            if env_keys_present:
                log.error(
                    "MCP API-key store is configured but UNREADABLE — env keys "
                    "(MCP_API_KEYS/SQLHANDLER_API_KEYS) still authenticate; minted "
                    "keys-store keys cannot be verified and are refused until the "
                    "store recovers."
                )
            else:
                log.error(
                    "MCP API-key store is configured but UNREADABLE — no env keys "
                    "are configured, so /mcp fails CLOSED (503) for every caller "
                    "until the store recovers."
                )

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "").startswith("/mcp"):
            keys = self._keys()
            # P1-4 fail-closed, reconciled (task-11 follow-up): the store's
            # STATE decides arming — a CONFIGURED-but-empty store (last key
            # revoked) arms the gate, a disabled one leaves the openMode
            # escape — but a store FAULT must not refuse a credential that
            # does not live in the store. Env keys are read from the process
            # environment, so with them configured the request is SERVED and
            # only the unverifiable minted keys are refused (401); with no
            # env keys nothing can authenticate -> 503.
            store_state = _keys_store_state()
            store_ok = store_state != "unreadable"
            if not store_ok:
                # A store that LOADED and then became unreadable (a mount
                # hiccup, a truncated write) must not strand keys the process
                # already holds in memory: _load keeps the last-good contents
                # and list_keys() still returns them (cross-validation
                # 2026-11-12, P2). Serve that last-good set, loudly; only a
                # store we never read AND cannot authenticate against is a 503.
                last_good = _admin_keys.list_keys()
                if not keys and not last_good:
                    self._log_store_unreadable(env_keys_present=False)
                    resp = JSONResponse({"error": "authentication store unavailable"}, status_code=503)
                    await resp(scope, receive, send)
                    return
                self._log_store_unreadable(env_keys_present=bool(keys) or bool(last_good))
                store_ok = True  # serve from last-good contents
            if keys:
                gate_on = True
            else:
                gate_on = store_state != "disabled"
            if gate_on:
                # D19 explicit-over-ambient (parity with _admin_presented_keys
                # on /api and with MultimodalRAG's mcp_auth): collect EVERY
                # presented credential — explicit X-API-Key/X-API-Token claims
                # first, then the ambient Authorization Bearer — and resolve
                # the first RECOGNIZED one. Picking the wire-order FIRST of
                # authorization/x-api-key let a relay's own server-level
                # Bearer shadow a per-key X-API-KEY override riding the same
                # request (pcai-llm-gateway's resolve_mcp_headers emits
                # exactly that pair: the server-level auth as Bearer, then
                # the calling key's stored overrides merged last-wins under
                # their own header names) — the explicit claim was never
                # read, so every relayed call resolved as the shared server
                # identity.
                api_claims: list[str] = []
                bearer_claims: list[str] = []
                for k, v in scope.get("headers", []):
                    lk = k.lower() if isinstance(k, bytes) else k
                    if lk in (b"x-api-key", b"x-api-token"):
                        value = v.decode("latin-1").strip()
                        if value and value not in api_claims:
                            api_claims.append(value)
                    elif lk == b"authorization":
                        scheme, _, token = v.decode("latin-1").partition(" ")
                        if scheme.lower() == "bearer":
                            value = token.strip()
                            if value and value not in bearer_claims:
                                bearer_claims.append(value)
                matched: str | None = None
                store_entry: dict | None = None
                # Explicit phase: a recognized claim wins; an UNRECOGNIZED
                # explicit claim is a hard refusal — never redeemed as the
                # ambient Bearer behind it (the _admin_resolve_caller
                # posture: a wrong key is never 'the caller behind it').
                for candidate in api_claims:
                    if keys:
                        matched = _identity.match_api_key(candidate, keys)
                        if matched is not None:
                            store_entry = None
                            break
                    # Store fallback per candidate: a minted key (keys file)
                    # when no env key matched. No-op (None, zero I/O) when
                    # the store is disabled — and SKIPPED when it is
                    # unreadable (minted keys are unverifiable -> 401).
                    store_entry = (
                        _admin_keys.match_presentation(candidate) if store_ok else None
                    )
                    if store_entry is not None:
                        matched = None
                        break
                if matched is None and store_entry is None and not api_claims:
                    # Ambient phase: reached only when NOTHING explicit was
                    # claimed — bearer-only and keyless requests keep their
                    # exact pre-change behavior.
                    for candidate in bearer_claims:
                        if keys:
                            matched = _identity.match_api_key(candidate, keys)
                            if matched is not None:
                                store_entry = None
                                break
                        store_entry = (
                            _admin_keys.match_presentation(candidate) if store_ok else None
                        )
                        if store_entry is not None:
                            matched = None
                            break
                if matched is None and store_entry is None:
                    resp = JSONResponse(
                        {"error": "unauthorized: missing or invalid API key"},
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                    await resp(scope, receive, send)
                    return
                # ADDITIVE identity feed: record WHICH key matched (its
                # fingerprint, never the key) for the inner middleware. A
                # store match records the minted fingerprint the SAME way an
                # env match records the static one (identity spine unchanged:
                # key-class caller). A SUBJECT-BOUND key (self-minted by an
                # SSO user) additionally records its subject: the key rung
                # then resolves a subject-carrying Caller and policy grants
                # BY NAME apply to the human, not just to the fp.
                state = scope.setdefault("state", {})
                if store_entry is not None:
                    state[self.KEY_FP_STATE] = store_entry.get("fp")
                    if store_entry.get("subject"):
                        state[self.KEY_SUBJECT_STATE] = str(store_entry["subject"])
                else:
                    state[self.KEY_FP_STATE] = _identity.key_fp(matched)
        await self.app(scope, receive, send)


# The OIDC rung's static-key source (registered now that the middleware
# above exists): a Bearer value matching a configured static key is the KEY
# rung's credential and is NEVER parsed as a JWT. The callable re-reads the
# env per call, so key rotation needs no restart and nothing is cached here.
_identity.set_static_keys_source(_McpApiKeyMiddleware._keys)


def _key_subject_lookup(fp: str) -> str | None:
    """The subject a SELF-MINTED key is bound to (store-verified at mint time).

    Wired into the identity ladder so a subject-bound key presented over /api
    resolves to the same subject-carrying caller it gets on /mcp — otherwise a
    key minted BY a human would act as an anonymous key on the REST surface
    (fail-restrictive, but inconsistent with its documented behaviour).
    Admin-minted keys have no subject and stay key-only.
    """
    try:
        for entry in _admin_keys.list_keys():
            if entry.get("fp") == fp and entry.get("subject"):
                return str(entry["subject"])
    except Exception:  # a store hiccup must never block authentication
        logger.debug("key subject lookup failed", exc_info=True)
    return None


_identity.set_key_subject_lookup(_key_subject_lookup)


def _match_configured_key(raw: str):
    """Authenticate a presented credential against the SAME union the /mcp gate
    uses: the env key list (raw compare) and the minted keys store (digest
    compare). Returns (fingerprint, subject) or None — the identity ladder's
    key rung, so /api accepts exactly what /mcp accepts."""
    if not raw:
        return None
    for candidate in _McpApiKeyMiddleware._keys():
        if candidate and hmac.compare_digest(raw.encode("utf-8"), candidate.encode("utf-8")):
            fp = _identity.key_fp(candidate)
            return (fp, _key_subject_lookup(fp))
    entry = _admin_keys.match_presentation(raw)
    if entry is not None:
        subject = str(entry.get("subject") or "") or None
        return (str(entry.get("fp") or ""), subject)
    return None


_identity.set_key_matcher(_match_configured_key)


class _CallerIdentityMiddleware:
    """ASGI middleware: resolve one Caller per request (identity spine, Stage 1).

    Added BEFORE ``add_middleware(_McpApiKeyMiddleware)`` — Starlette applies
    middleware LIFO, so this runs INSIDE the key check and sees the
    fingerprint the key middleware recorded in ``scope["state"]``.

    Pure resolution + recording: it never rejects anything (the 401 posture
    stays _McpApiKeyMiddleware's, and the anonymous-401 posture when
    ``SQLHANDLER_REQUIRE_IDENTITY`` is on stays _IdentityRequiredMiddleware's —
    the gate wraps OUTSIDE this one). The resolved Caller rides
    ``scope["state"]["sqlhandler.caller"]`` where the tool dispatch /
    webui / resource handlers read it, and is also published to
    ``identity.CALLER_CONTEXT`` so the audit writer (and any contextvar-based
    consumer inside the REQUEST's async task) sees it. The QueryJob thread
    still receives the caller EXPLICITLY — contextvars do not cross a raw
    ``threading.Thread``.

    Rungs (see sqlhandler.identity for the full ladder): relay attribution
    headers only over a key-valid request → OIDC bearer JWT (verified RS256
    against the configured JWKS, and only when the Bearer value is not a
    configured static key) → oauth2-proxy headers only under
    SQLHANDLER_TRUST_BROWSER_HEADERS → matched-key fingerprint → anonymous.
    """

    CALLER_STATE = "sqlhandler.caller"

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        token = None
        if scope["type"] == "http":
            caller = _identity.caller_from_scope(scope)
            state = scope.setdefault("state", {})
            state[self.CALLER_STATE] = caller
            # Request-scoped contextvars (audit + engine). Set inside the
            # request's async context so they never leak across requests —
            # ContextVar.set is scoped to the current task. The ENGINE slot
            # makes caller=-less engine calls policy-aware as well: every
            # dispatch/tool path forwards the caller explicitly (the primary
            # wiring), but this is the fail-closed backstop for any path that
            # forgets, and asyncio.to_thread copies the context into the
            # worker thread so the MCP dispatch body sees it. Explicit
            # caller= still wins; QueryJob's raw thread cannot inherit it and
            # keeps riding the caller on the job object.
            _identity.CALLER_CONTEXT.set(caller)
            token = set_current_caller(caller)
        try:
            await self.app(scope, receive, send)
        finally:
            if token is not None:
                reset_current_caller(token)


class _IdentityRequiredMiddleware:
    """ASGI middleware: reject ANONYMOUS callers on the data surfaces.

    Env ``SQLHANDLER_REQUIRE_IDENTITY`` (truthy: 1/true/yes/on,
    case-insensitive, re-read PER REQUEST like every SQLhandler env) turns
    the optional-auth posture into an enforced one: a request to ``/mcp``
    or ``/api/*`` whose resolved Caller is anonymous gets

        401 {"error": "identity required: authenticate with a key
        (X-API-Key/Bearer), an OIDC bearer token, or via the gateway"}
        + WWW-Authenticate: Bearer

    NEVER gated: ``/health``, ``/ready``, ``/metrics`` — kubelet probes
    cannot carry secrets (live-learned 2026-09-18; gating them makes the
    pod NotReady and unscrapeable, an outage, not a hardening) — and the
    ``/ui`` shell, whose page loads from static bytes and fetches its data
    through the gated ``/api`` routes (webui.register_ui: every /api/*
    handler is separate from the HTML shell; the browser then authenticates
    exactly like any other client). An unset env is BYTE-IDENTICAL to the
    pre-gate behavior (the middleware is registered either way so its env
    stays per-request flippable, and the gate body returns False without
    touching anything).

    ``/api/admin/*`` is EXEMPT (Lead-approved 2026-09-30): the admin surface
    self-gates with a STRICTER check than this middleware could apply here —
    ``require_admin`` authenticates the presented key itself (the /api surface
    has no key middleware, so the generic gate's caller is anonymous there
    regardless of a presented X-API-Key) and then authorizes against the
    policy's ``admins`` list (403 non-admin). Exempting it changes NO outcome
    (a credentialed admin passes both layers; an anonymous or non-admin
    caller is refused by require_admin with 401/403) while keeping the gate's
    /api posture byte-identical for every other route. Scope is EXACTLY the
    admin prefix — never /api/*.

    Added AFTER ``_CallerIdentityMiddleware`` in the add_middleware order →
    Starlette LIFO puts it OUTSIDE the resolver (which is outside the key
    middleware) — the layering is: key gate → identity gate → caller
    resolution → routes. By the time this runs, _CallerIdentityMiddleware
    has already populated ``scope["state"]["sqlhandler.caller"]`` on the
    request's way IN (this middleware sits between the resolver and the
    routes, so the state slot is populated before BOTH the gate check and
    the app), so the gate reads the resolved Caller instead of re-resolving.
    """

    ENV_NAME = "SQLHANDLER_REQUIRE_IDENTITY"

    #: Path prefixes the gate protects (the data surfaces). /api/admin/* is
    #: subtracted below (SELF-GATED: require_admin's 401-anonymous +
    #: 403-non-admin is strictly stronger than this 401-anonymous-only gate).
    GATED_PREFIXES = ("/mcp", "/api")

    #: The self-gating admin surface (exempt from the generic gate; Lead
    #: approval 2026-09-30 — see the class docstring for the reasoning).
    SELF_GATED_PREFIX = "/api/admin/"

    #: Paths NEVER gated — kubelet probes cannot carry secrets (2026-09-18),
    #: and the UI shell is static bytes (its data comes through gated /api):
    #: the html_page mounts at "/", "/ui" and "/ui/index.html".
    #: /api/whoami joins them (D-UI, 2026-10): it is the shell's identity
    #: probe — a PREVIEW of what a gated call would resolve to (audit-safe
    #: shape, no grant, no admin answer), so gating it would blind exactly
    #: the caller it exists to tell "why am I 401-ing?" while admitting
    #: nothing (every gated route re-resolves on its own).
    #: /oauth/* joins them (D22, 2026-10): the SSO login round trip IS the
    #: way an anonymous visitor becomes authenticated — gating it would
    #: make sign-in unreachable. The callback verifies the exchanged token
    #: with the full D21 machinery before any cookie exists, so the exempt
    #: surface admits nothing by itself.
    UNGATED_EXACT = (
        "/",
        "/health",
        "/ready",
        "/metrics",
        "/api/whoami",
        "/oauth/login",
        "/oauth/oidc/callback",
        "/oauth/logout",
        "/ui",
        "/ui/index.html",
    )

    def __init__(self, app):
        self.app = app

    @classmethod
    def _required(cls) -> bool:
        return os.environ.get(cls.ENV_NAME, "").strip().lower() in ("1", "true", "yes", "on")

    @classmethod
    def _gated_path(cls, path: str) -> bool:
        if path in cls.UNGATED_EXACT or path == "/" or path.startswith(("/ui/", "/static/")):
            return False
        # /api/admin/* self-gates (require_admin: 401 anon THEN 403
        # non-admin — strictly stronger than this gate's 401-only check;
        # the exemption is the Lead-approved 2026-09-30 design note).
        if path.startswith(cls.SELF_GATED_PREFIX):
            return False
        return path.startswith(cls.GATED_PREFIXES)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self._required() and self._gated_path(scope.get("path", "")):
            caller = (scope.get("state") or {}).get(_CallerIdentityMiddleware.CALLER_STATE)
            if caller is None:
                # Defense in depth: no resolver output in scope state (a
                # re-ordered stack, or a direct call). Resolve here rather
                # than trusting the slot — an absent slot must never widen
                # the gate.
                caller = _identity.caller_from_scope(scope)
            if caller is not None and caller.is_anonymous:
                resp = JSONResponse(
                    {
                        "error": "identity required: authenticate with a key "
                        "(X-API-Key/Bearer), an OIDC bearer token, or via the gateway"
                    },
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)

def main(argv: list | None = None) -> None:
    # Load .env FIRST so every setting -- including SQLHANDLER_TRANSPORT,
    # which is read by argparse below -- can come from the env file. The
    # later load_dotenv() inside _handler() stays for programmatic callers
    # and is a no-op once variables are set (existing env always wins).
    load_dotenv()
    parser = argparse.ArgumentParser(description="SQLhandler MCP server")
    parser.add_argument(
        "--transport",
        default=os.environ.get("SQLHANDLER_TRANSPORT", "stdio"),
        choices=["stdio", "streamable-http"],
        help="MCP transport (stdio or streamable-http).",
    )
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", default=9097, type=int)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    if args.transport == "stdio":
        asyncio.run(_run_stdio(mcp))
        return

    app = _build_http_app()
    uvicorn.run(app, host=args.host, port=args.port)


def _policy_readiness_warning() -> dict:
    """The additive policy posture fields for /ready ({} when healthy).

    Module-level so it can be unit-tested without standing up a backend: the
    distinction it draws is the whole point and it must not regress into one
    sentence again.

    THREE states, and they must not be described with one sentence:

      * file MISSING (never written) -> an EMPTY, PERMISSIVE Policy: no row
        filters, no masks, nothing hidden. This is the intended BOOTSTRAP
        state — a fresh install serves immediately so an operator can reach
        the admin panel and author the restrictions. Verified against
        policy_store().get(): an absent live file yields groups_for() == ()
        and every rule default-permissive.
      * file PRESENT but invalid -> _BROKEN_POLICY hides every covered table.
        Fail-closed on DATA, but the pod still serves (and stays reachable).
      * file PRESENT and valid -> enforced.

    The missing-file state is reachable in CLAIM mode (the claim mounts empty
    on first boot and _seed_policy_from_configmap is best-effort). It is
    reported as a WARNING and does NOT gate readiness: gating it made a
    first-boot pod unreachable, including the panel that would fix it.
    """
    out: dict = {}
    try:
        # Force a load FIRST: policy_health() deliberately never triggers a
        # reload (a probe must not depend on one succeeding), so "loaded" is
        # False for a perfectly valid file that simply has not been read yet.
        # Reading it here is correct — /ready gates traffic, not process life.
        _policy.policy_store().get()
        ph = _policy.policy_health()
        path = ph.get("source")
        # MISSING vs INVALID are different states with different data-safety
        # postures. A file that vanished AFTER a successful load keeps the last
        # valid policy (safe, unchanged).
        file_missing = bool(path) and not os.path.exists(path)
        if ph.get("enabled") and not ph.get("loaded"):
            out["policy"] = ph
            if ph.get("broken"):
                # Present but INVALID: the loader returned the broken
                # sentinel, so every covered table is already hidden.
                # Fail-closed on DATA; the pod still serves and stays reachable.
                out["policy_warning"] = (
                    "policy enabled but the file is invalid and no valid policy has ever "
                    "loaded — failing CLOSED (all covered tables hidden)"
                )
            elif file_missing:
                # MISSING: the PERMISSIVE BOOTSTRAP DEFAULT — no row filters,
                # no masks, nothing hidden. Deliberate, so a fresh install can
                # be administered. Warn loudly (an operator must never believe
                # restrictions are in force when none are) but do NOT gate:
                # /ready answers "can this pod serve", and it can.
                out["policy_warning"] = (
                    "policy enabled but NO policy file exists — serving the PERMISSIVE "
                    "DEFAULT: every table is visible and no column is masked. This is the "
                    "bootstrap state; author the policy in the admin panel to restrict access."
                )
    except Exception:  # a probe must never fail the pod it is checking
        pass
    try:
        # Bootstrap admin is a POSTURE, not a health failure: with no policy
        # loaded the configured API key is the administrator. Surfaced here
        # only while it is ACTIVE, so the historical /ready shape is
        # unchanged everywhere else.
        if _admin_keys.bootstrap_admin_active():
            out["bootstrap_admin"] = (
                "active: no policy is loaded — the configured API key is the administrator"
            )
    except Exception:  # a probe must never fail the pod it is checking
        pass
    return out


def _build_http_app():
    """Assemble the streamable-HTTP Starlette app (MCP + UI + probes + auth).

    Extracted from main() so tests can drive the real app stack (the fleet
    convention in every other server's test suite).
    """
    # Streamable HTTP with the standard initialize handshake AND stateless
    # per-request handling (stateless_http=True). The low-level Server serves
    # the standard handshake so any MCP client can connect, while each request
    # stays self-contained so the deployment can scale to multiple replicas
    # (no in-memory per-pod session to get "Session not found").
    app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        transport_security=_transport_security,
    )

    # Read-only web explorer + JSON API (list/describe/query/preview) over
    # the same process-wide engine. Served at / and /ui; API under /api.
    register_ui(app, _handler)

    # Liveness/readiness routes for the k8s probes.
    async def _health(_request) -> JSONResponse:
        # policy_health (additive, probe-safe): the enforcement posture -
        # enabled / loaded / broken - rides the liveness body so a broken
        # policy file is diagnosable from the probe alone. Never fails the
        # probe: liveness answers process-up regardless of policy state.
        body = {"status": "ok"}
        try:
            policy = _policy.policy_health()
            # Additive ONLY when enforcement is on (or the store is in a
            # broken/degraded state): the historical liveness shape stays
            # byte-identical for deployments without a policy file, while a
            # broken policy file is still diagnosable from the probe body.
            if policy and (policy.get("enabled") or policy.get("broken") or policy.get("degraded")):
                # Write posture rides the same object. READ FROM THE
                # STARTUP CACHE on purpose: this is the LIVENESS path, and
                # os.access on a hung mount would block the event loop past
                # the 5s probe timeout and restart-loop every replica. The
                # cached value is computed once before traffic is accepted,
                # so it can never be stale in a way that matters here.
                # Liveness stays "ok": this is posture, not health.
                policy["writable"] = _cached_policy_write_posture().get("writable") is True
                body["policy"] = policy
        except Exception:
            pass
        return JSONResponse(body)

    async def _ready(_request) -> JSONResponse:
        # Backend-aware readiness: only report "ready" when the configured data
        # source is actually reachable (OneLake DFS token+list, S3 list,
        # Iceberg catalog, or NFS root). If the credential/endpoint breaks, the
        # pod drops out of the Service so traffic stops reaching a dead backend
        # and the failure becomes visible. Disable with SQLHANDLER_READINESS_CHECK=0.
        # POLICY POSTURE IS REPORTED, NOT GATED.
        #
        # A MISSING policy file resolves to a PERMISSIVE default policy: no
        # row filters, no column masks, nothing hidden. That is a deliberate
        # product decision, not an oversight — a fresh install must come up
        # SERVING so the operator can reach the admin panel and author the
        # restrictions. Gating /ready on it (as an earlier revision did) made
        # a first-boot claim with a failed seed into an unreachable pod:
        # out of the Service, so the very panel that fixes it was unreachable.
        #
        # The safety boundary is therefore:
        #   * MISSING file  -> permissive default, pod READY (bootstrap state;
        #     the startup warning says the deployment is unrestricted);
        #   * PRESENT but INVALID -> _BROKEN_POLICY, every covered table
        #     hidden, pod READY (fails closed on data, still reachable);
        #   * PRESENT and VALID -> enforced.
        # An operator who wants a hard floor before any human signs in can
        # author the policy file up front (it is seeded from the ConfigMap in
        # claim mode) — the panel then never sees the permissive state.
        #
        # /ready keeps reporting the posture additively so the state is
        # visible from the probe, but it must not fail: readiness answers
        # "can this pod serve", and a permissive policy can.
        _refresh_policy_write_posture()
        posture = _policy_readiness_warning()
        if os.environ.get("SQLHANDLER_READINESS_CHECK", "1").strip().lower() not in (
            "1",
            "true",
            "yes",
            "on",
        ):
            return JSONResponse({"status": "ready", **posture})
        try:
            engine = await asyncio.wait_for(asyncio.to_thread(_handler), timeout=2)
            err = await asyncio.wait_for(asyncio.to_thread(engine.provider.check_connection), timeout=15)
        except TimeoutError:
            return JSONResponse({"status": "not ready", "error": "backend check timed out"}, status_code=503)
        except Exception as exc:
            return JSONResponse({"status": "not ready", "error": str(exc)}, status_code=503)
        if err:
            return JSONResponse({"status": "not ready", "error": err}, status_code=503)
        # The policy gate already ran at the top of this route (it must not be
        # bypassable by the backend check or READINESS_CHECK=0); here only the
        # healthy-path body remains.
        return JSONResponse({"status": "ready", **posture})

    app.add_route("/health", _health)
    app.add_route("/ready", _ready)

    # Prometheus scrape endpoint (Prometheus text exposition; engine gauges
    # included via the same process-wide engine — list_tables is cached so
    # scraping is cheap).
    async def _metrics(_request) -> Response:
        try:
            engine = await asyncio.to_thread(_handler)
        except Exception:
            engine = None
        return Response(
            content=observability.metrics.render(engine),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    app.add_route("/metrics", _metrics)

    # When SQLHANDLER_API_TOKEN is set, every /api/* call must present one
    # of its tokens (Authorization: Bearer, X-API-Token or X-API-Key; the
    # env may be a comma-separated LIST) — for machine callers of the JSON
    # API on deployments that are NOT behind the PCAI oauth2-proxy gateway.
    # /mcp, /ui and /health|/ready are unaffected.
    api_token = os.environ.get("SQLHANDLER_API_TOKEN", "").strip()
    if api_token:
        app.add_middleware(_ApiTokenMiddleware, token=api_token)

    # /mcp API-key gate. The CHART now wires MCP_API_KEYS unconditionally
    # from an operator-created Secret (auth is MANDATORY for SQLhandler: it
    # reads the whole data lake), so the open path below is the documented
    # LOCAL-DEV escape only (chart value security.apiKey.openMode=true, or a
    # plain container run with no key env). When neither MCP_API_KEYS (the
    # fleet-universal var) nor SQLHANDLER_API_KEYS is set, /mcp behaves
    # exactly as before; when either is set, /mcp requires a key. Loud
    # startup line either way so the posture is never ambiguous.
    _mcp_keys = _McpApiKeyMiddleware._keys()
    # Caller-identity resolution (identity spine) is added BEFORE the key
    # middleware: Starlette applies middleware LIFO, so _CallerIdentity runs
    # INSIDE the key check and sees the matched key's fingerprint that
    # _McpApiKeyMiddleware records into scope["state"]. Resolution-only -
    # it never rejects (the 401 posture stays the key middleware's).
    app.add_middleware(_CallerIdentityMiddleware)
    # Identity-required gate: registered AFTER the resolver -> LIFO puts it
    # OUTSIDE the resolver but still INSIDE the key middleware - the gate
    # reads the resolver's Caller from scope state and adds the anonymous
    # 401 on /mcp + /api/* when SQLHANDLER_REQUIRE_IDENTITY is truthy.
    # Registered unconditionally so the env stays per-request flippable;
    # unset env = byte-identical pass-through inside the middleware.
    app.add_middleware(_IdentityRequiredMiddleware)
    app.add_middleware(_McpApiKeyMiddleware)
    if _mcp_keys:
        logging.getLogger("sqlhandler.server").info(
            "API-key auth ENABLED on /mcp (sources: MCP_API_KEYS/SQLHANDLER_API_KEYS; "
            "%d key(s) configured — comma-separated list; adding/removing a key needs a "
            "rollout restart, because a secretKeyRef env var is not updated in a running pod)",
            len(_mcp_keys),
        )
    else:
        logging.getLogger("sqlhandler.server").warning(
            "=" * 72
        )
        logging.getLogger("sqlhandler.server").warning(
            "Neither MCP_API_KEYS nor SQLHANDLER_API_KEYS is set — /mcp is OPEN "
            "(LOCAL-DEV escape; SQLhandler reads the whole data lake, so this is "
            "not a production posture). The chart wires the key from a Secret by "
            "default; set security.apiKey.openMode=true only for local dev."
        )
        logging.getLogger("sqlhandler.server").warning("=" * 72)

    # MCP read-only mode (decision D2): run_sql is SELECT-only unless the
    # operator sets SQLHANDLER_MCP_READONLY=0. Enforced in run_sql(); logged
    # here so the posture is visible at startup either way.
    _log = logging.getLogger("sqlhandler.server")
    if mcp_readonly_enabled():
        _log.info("MCP read-only mode ON (SQLHANDLER_MCP_READONLY): run_sql accepts SELECT-only queries.")
    else:
        _log.warning(
            "SQLHANDLER_MCP_READONLY=0 — MCP run_sql accepts multi-statement DDL. "
            "Attached external catalogs stay read-only regardless."
        )


    # Policy WRITE posture (the read-only-ConfigMap incident): policy
    # enforcement can be perfectly healthy while every admin write fails
    # at the last moment (ConfigMap mode) - say which posture this
    # deployment is in, loudly, where the operator configures persistence.
    _log_policy_write_posture()
    # Policy ENFORCEMENT posture: a missing file means the deployment is
    # serving the PERMISSIVE default. That is the intended bootstrap state,
    # but it must never be silent — an operator who believes restrictions are
    # in force when none are is the real hazard, not the permissiveness.
    _log_policy_enforcement_posture()
    # Async query jobs (additive): submit/status/result/cancel as MCP tools
    # + /api/jobs/* — the registry is in-memory (a restart clears it), so
    # say so at startup where the operator configures persistence knobs.
    _log.info(
        "Async query jobs enabled: in-memory registry (restart clears it), "
        "cap SQLHANDLER_MAX_JOBS=%d, timeout from SQLHANDLER_QUERY_TIMEOUT; "
        "results are handed over once then freed.",
        _jobs.max_jobs_env(),
    )

    # Saved-query write posture (the audit's poisoning warning): a saved
    # query is a template other agents run, so writes require a credential
    # whenever one is configured. No credential env = known
    # single-user-local mode — writes stay open, logged loudly either way.
    # The gated branch also names the ADMIN escape hatch (saved.write_caller_
    # is_admin): a deployment whose normal posture is SSO with no key in the
    # browser needs to read, at startup, that its designated admins can still
    # edit — otherwise "writes are refused" reads as "your own panel is
    # broken" (which is exactly the incoherence this gate had).
    if _saved.auth_configured():
        _log.info(
            "Saved-query writes are gated: %s configured — unauthenticated "
            "query_save/query_delete (MCP or /api/saved-queries) is refused; "
            "policy-designated admins may still write via their resolved "
            "identity (SSO/OIDC session, browser headers, or key).",
            ", ".join(_saved.credential_sources()),
        )
    else:
        _log.warning(
            "No credential source is configured (SQLHANDLER_API_TOKEN / "
            "MCP_API_KEYS / SQLHANDLER_API_KEYS) — saved-query WRITES are OPEN "
            "(known single-user-local mode). Set a credential to gate them."
        )
    _log_saved_query_durability()

    # DNS-rebinding protection on /mcp (ON by default — Origin validation
    # always; strict Host validation when SQLHANDLER_ALLOWED_HOSTS is set).
    _allowed_hosts = _env_list("SQLHANDLER_ALLOWED_HOSTS")
    app.add_middleware(_McpTransportGuard)
    _log.info(
        "MCP transport guard ON (/mcp): origin validation %s, host validation %s",
        "SQLHANDLER_ALLOWED_ORIGINS" if _env_list("SQLHANDLER_ALLOWED_ORIGINS") else "(default: no browser origins)",
        f"SQLHANDLER_ALLOWED_HOSTS={_allowed_hosts}" if _allowed_hosts else "(no allowlist set — set mcp.allowedHosts to pin)",
    )

    # Browser CORS (decision D3): same-origin only by default. The old
    # default ("*" via SQLHANDLER_CORS_ORIGINS) let ANY web page read
    # /api/* and drive /mcp cross-origin. SQLHANDLER_ALLOWED_ORIGINS lists
    # extra browser origins (comma-separated); the legacy
    # SQLHANDLER_CORS_ORIGINS is still honored when explicitly set (it used
    # to default to "*", so unset now means "no cross-origin at all").
    # With no middleware, responses carry no Access-Control-Allow-Origin —
    # browsers refuse cross-origin reads; same-origin requests are
    # unaffected, and _McpTransportGuard blocks browser-originated /mcp
    # traffic regardless of middleware order.
    origins = _env_list("SQLHANDLER_ALLOWED_ORIGINS") or _env_list("SQLHANDLER_CORS_ORIGINS")
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=["Mcp-Session-Id"],
        )
        _log.info("CORS scoped to %d origin(s): %s", len(origins), ", ".join(origins))
    else:
        _log.info("CORS: same-origin only (no SQLHANDLER_ALLOWED_ORIGINS configured).")

    # Response compression (default ON - agent-facing tool results are
    # markdown/JSON-heavy text, so gzip compresses them 5-10x; the ingress hop
    # and slow callers both win). ORDER: added between the CORS block and the
    # outermost probes/body gates, and Starlette applies middleware LIFO, so
    # the effective request flow is ProbesAuth/BodyLimit -> GZip -> CORS ->
    # _McpTransportGuard -> key/identity gates: auth and policy layers always
    # see the UNCOMPRESSED request first, and a 401/421 refusal still reaches
    # the client as plain bytes. GZip runs INNERMOST of the policy layers.
    # Streaming safety: the MCP streamable-HTTP transport can answer with SSE
    # (text/event-stream); Starlette's GZipMiddleware excludes that media
    # type by default (byte-for-byte pass-through, no buffering) and
    # compresses plain chunked responses chunk-wise with Z_SYNC_FLUSH
    # (pinned by tests/test_compression.py reading a streamed response
    # incrementally). json_response=True (our /mcp mode) answers POSTs with
    # buffered JSON anyway; /metrics and /health|/ready are ordinary buffered
    # responses (the tiny probe bodies fall under min_size and pass through
    # untouched).
    _compression = load_compression_config()
    if _compression.mode == "gzip":
        app.add_middleware(GZipMiddleware, minimum_size=_compression.min_size, compresslevel=3)
        _log.info(
            "Response compression ON (gzip, min_size=%d bytes; SQLHANDLER_COMPRESSION / "
            "SQLHANDLER_COMPRESSION_MIN_SIZE). SSE responses are excluded by the middleware "
            "and stay uncompressed.",
            _compression.min_size,
        )
    else:
        _log.info("Response compression OFF (SQLHANDLER_COMPRESSION=off).")

    # P1-6 (audit): systemic /api/* request-body cap (default 2 MB,
    # SQLHANDLER_API_BODY_MAX_BYTES). Registered so it wraps the /api
    # surface before any handler buffers a body; the per-route bounded
    # reads in webui.py stay as the inner net with the larger upload cap.
    app.add_middleware(webui._ApiBodyLimitMiddleware)

    # Optional auth gate on /metrics + /ready (default OFF = unchanged).
    app.add_middleware(_ProbesAuthMiddleware)
    if _truthy("SQLHANDLER_METRICS_AUTH"):
        if not _ProbesAuthMiddleware._expected():
            _log.warning(
                "SQLHANDLER_METRICS_AUTH=1 but no credential source is configured "
                "(SQLHANDLER_API_TOKEN / MCP_API_KEYS / SQLHANDLER_API_KEYS) — "
                "/metrics and /ready will 401 for EVERYONE (fail closed)."
            )
        else:
            _log.info("Auth gate ON for /metrics + /ready (SQLHANDLER_METRICS_AUTH).")
    return app


if __name__ == "__main__":
    main()
