"""Security regressions for the engine's SQL construction and query memory.

AEGIS scan scan_bb8d28491285, zone A (engine SQL construction). Every test
asserts a PROPERTY - what an attacker must not be able to do, what must not
leak - never an implementation detail:

* 3-16  AEGIS-SAST-001 (CWE-89): the SET/DDL statements the engine builds now
        route through sqlhandler.sqlquote. DuckDB executes MULTI-STATEMENT
        text, so the pre-hardening f-string shape was a LIVE injection - the
        control test below fires the payload, and the helper tests prove it can
        no longer fire.
* 17    AEGIS-SAST-001: _explain_plan's caller-SQL execute asserts read-only
        for ITSELF, not only through its one caller.
* 55    AEGIS-LLM-005: an unbound caller is the documented INTERNAL TRUSTED
        path (ratified by tests/test_preview_fastpath.py); the boundary is now
        announced once instead of being silent.
* 61    AEGIS-LLM-006: query memory keeps the query SHAPE, never its literals,
        and the result cache keeps keying on the raw text.

Run: python -m pytest tests/test_engine_sql_hygiene.py -q
"""

import json
import logging
import os
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.dataset as pad
import pyarrow.parquet as pq
import pytest
import yaml

from sqlhandler import engine as engine_module
from sqlhandler import mcp_resources, resources, sqlquote
from sqlhandler.engine import SqlEngine, _current_temp_dir, _redact_sql_literals, _safe_ident
from sqlhandler.identity import Caller
from sqlhandler.policy import POLICY_ENABLED_ENV, POLICY_FILE_ENV, reset_policy_store
from sqlhandler.provider import DataProvider, TableInfo

#: A configured value that must stay a VALUE. With the pre-hardening f-string it
#: closed the literal and appended a statement; escaped, it is inert text.
EVIL = "/tmp/x'; CREATE TABLE pwned(a int); --"

#: The reserved-word table needs double quotes in SQL to be addressable.
ORDER_SQL = 'SELECT id, ssn FROM "order" ORDER BY id'


class HygieneProvider(DataProvider):
    """Two parquet tables: a normal path and a RESERVED-WORD table name.

    ``order`` is the interesting one - ``engine._safe_ident`` must double-quote
    it, so the DDL helpers receive the QUOTED token form on the real policy
    path (that form is what _QUOTED_IDENT_RE exists for).
    """

    kind = "fake"

    def __init__(self, root: Path):
        self.root = root

    def list_tables(self):
        return [
            TableInfo(name="work_order", schema="workorder", format="parquet"),
            TableInfo(name="order", schema="default", format="parquet"),
        ]

    def table_uri(self, info):
        return f"fake://{info.path}"

    def open_dataset(self, info, version=None):
        return pad.dataset(str(self.root / info.path), format="parquet")

    def check_version(self, info):
        return None


def _seed(root: Path) -> None:
    rows = pa.table(
        {
            "id": pa.array(range(3), type=pa.int64()),
            "ssn": [f"ssn-{i:03d}" for i in range(3)],
            "kind": ["a", "b", "a"],
        }
    )
    for rel in ("workorder/work_order", "order"):
        d = root / rel
        d.mkdir(parents=True, exist_ok=True)
        pq.write_table(rows, d / "part.parquet")


def _make_engine(tmp_path: Path, **kw) -> tuple[SqlEngine, Path]:
    root = tmp_path / "data"
    _seed(root)
    kw.setdefault("cache_ttl", 0)
    kw.setdefault("dataset_cache_ttl", 0)
    return SqlEngine(HygieneProvider(root), **kw), root


ALICE = Caller(cls="user", subject="alice", key_fp="sha256:aaaaaaaaaaaa", via="relay")


@pytest.fixture()
def policy_env(tmp_path, monkeypatch):
    """Enforcement ON: the DEFAULT group masks ssn on BOTH tables (so an
    anonymous caller is masked too) and filters one row of work_order."""
    monkeypatch.setenv(POLICY_ENABLED_ENV, "1")
    pf = tmp_path / "policy.json"
    pf.write_text(
        json.dumps(
            {
                "version": 1,
                "default_group": "analysts",
                "groups": {
                    "analysts": {
                        "tables": {
                            "workorder/work_order": {
                                "row_filter": "kind = 'a'",
                                "column_masks": {"ssn": "redact"},
                            },
                            "order": {"column_masks": {"ssn": "redact"}},
                        }
                    }
                },
                "subjects": {"alice": ["analysts"]},
            }
        )
    )
    monkeypatch.setenv(POLICY_FILE_ENV, str(pf))
    reset_policy_store()
    yield pf
    reset_policy_store()


def _tables(con) -> set[str]:
    rows = con.execute("SELECT table_name FROM information_schema.tables").fetchall()
    return {r[0] for r in rows}


# ---------------------------------------------------------------------------
# findings 4-10, 3: SET statements (configuration values must stay values)
# ---------------------------------------------------------------------------


def test_the_pre_hardening_shape_would_execute_the_injected_ddl():
    """NEGATIVE CONTROL: the payload is live against the OLD f-string shape.

    DuckDB executes multi-statement text, so this proves the cases below are
    security tests, not style tests: the only difference is the escaping.
    """
    con = duckdb.connect()
    try:
        con.execute("CREATE TABLE victim(a int)")
        # nosemgrep: AEGIS-SAST-001 - deliberate control: asserts the UNESCAPED shape IS exploitable
        con.execute("SET temp_directory='" + EVIL + "'")
        assert "pwned" in _tables(con), "control failed: the payload did not fire"
    finally:
        con.close()


def test_set_setting_keeps_a_configured_value_a_value():
    """findings 4-10: a configured spill path can never become SQL."""
    con = duckdb.connect()
    try:
        con.execute("CREATE TABLE victim(a int)")
        sqlquote.set_setting(con, "temp_directory", EVIL)
        assert "pwned" not in _tables(con)
        assert sqlquote.current_setting(con, "temp_directory") == EVIL
    finally:
        con.close()


def test_set_setting_refuses_a_setting_name_that_is_not_an_identifier():
    con = duckdb.connect()
    try:
        with pytest.raises(ValueError):
            sqlquote.set_setting(con, "temp_directory='/tmp'; DROP TABLE t; --", "/tmp")
        with pytest.raises(TypeError):
            sqlquote.set_setting(con, "temp_directory", object())
    finally:
        con.close()


@pytest.mark.parametrize(
    "value",
    [
        "plain",
        "it's",
        "''",
        "'; DROP TABLE t; --",
        "back\\slash",
        "line\nbreak",
        "%_wildcard",
        "unicode-\u00e9",
    ],
)
def test_quote_string_round_trips_through_duckdb(value):
    """A literal built by quote_string must evaluate back to the SAME value."""
    con = duckdb.connect()
    try:
        got = con.execute("SELECT " + sqlquote.quote_string(value)).fetchone()[0]
    finally:
        con.close()
    assert got == value


def test_quote_string_refuses_a_nul_byte():
    with pytest.raises(ValueError):
        sqlquote.quote_string("a\x00b")


def test_quote_ident_and_qualified_refuse_injection_text():
    with pytest.raises(ValueError):
        sqlquote.quote_ident("t; DROP TABLE x; --")
    with pytest.raises(ValueError):
        sqlquote.quote_qualified("ops.public.x; DROP TABLE y; --")
    with pytest.raises(ValueError):
        sqlquote.quote_qualified("ops..x")
    assert sqlquote.quote_qualified("ops.pg_catalog.pg_type") == '"ops"."pg_catalog"."pg_type"'


def test_current_setting_matches_duckdb_for_the_spill_knobs():
    """findings 3/9/10: the read side is a BOUND query with DuckDB's own value.

    _current_temp_dir() feeds the _same_dir() comparison that decides whether
    the spill directory is re-SET, so the read must be exact - including a value
    containing a quote.
    """
    con = duckdb.connect()
    try:
        sqlquote.set_setting(con, "temp_directory", "/tmp/it's spill")
        for setting in ("temp_directory", "max_temp_directory_size", "threads"):
            expected = con.execute("SELECT current_setting('" + setting + "')").fetchone()[0]
            # Same value; duckdb_settings() reports it textually (threads: '32'
            # vs 32), which is what _current_temp_dir() stringifies anyway.
            assert _current_temp_dir(con, setting) == str(expected)
        for setting in ("temp_directory", "max_temp_directory_size"):
            expected = con.execute("SELECT current_setting('" + setting + "')").fetchone()[0]
            assert sqlquote.current_setting(con, setting) == expected
    finally:
        con.close()


def test_engine_lockdown_reads_back_the_configured_spill_dir(tmp_path, monkeypatch):
    """finding 4 end-to-end: the spill path round-trips through the lockdown."""
    from sqlhandler.engine import _duckdb_fs_lockdown

    spill = tmp_path / "spill dir"
    monkeypatch.setenv("SQLHANDLER_DUCKDB_TEMP_DIR", str(spill))
    con = duckdb.connect()
    try:
        _duckdb_fs_lockdown(con)
        assert os.path.realpath(_current_temp_dir(con)) == os.path.realpath(str(spill))
    finally:
        con.close()


def test_memory_budget_ignores_a_poisoned_budget_value(monkeypatch):
    """findings 7-8: the cgroup-derived budget is CONFIGURATION, never SQL."""
    from sqlhandler.engine import _apply_memory_budget

    poisoned = {"memory_limit": "1GB'; CREATE TABLE pwned(a int); --", "threads": 1}
    monkeypatch.setattr(resources, "duckdb_budget", lambda: poisoned)
    con = duckdb.connect()
    try:
        _apply_memory_budget(con)
        assert "pwned" not in _tables(con)
    finally:
        con.close()


def test_lockdown_ignores_a_poisoned_temp_size(tmp_path, monkeypatch):
    """findings 5/10: SQLHANDLER_DUCKDB_MAX_TEMP_SIZE is a value, not SQL."""
    from sqlhandler.engine import _duckdb_fs_lockdown

    monkeypatch.setenv("SQLHANDLER_DUCKDB_TEMP_DIR", str(tmp_path / "spill"))
    monkeypatch.setenv("SQLHANDLER_DUCKDB_MAX_TEMP_SIZE", "20GB'; CREATE TABLE pwned(a int); --")
    con = duckdb.connect()
    try:
        _duckdb_fs_lockdown(con)
        assert "pwned" not in _tables(con)
    finally:
        con.close()


# ---------------------------------------------------------------------------
# findings 11-16: DDL statements (relation names are identifiers)
# ---------------------------------------------------------------------------


def test_create_or_replace_view_refuses_an_injected_view_name():
    con = duckdb.connect()
    try:
        with pytest.raises(ValueError):
            sqlquote.create_or_replace_view(con, 'v; DROP TABLE t; --', 'SELECT 1')
        with pytest.raises(ValueError):
            sqlquote.create_or_replace_temp_table(con, 'v) AS (SELECT 1); --', 'SELECT 1')
    finally:
        con.close()


@pytest.mark.parametrize("raw_name", ["order", "my-table", "2024 sales", "select"])
def test_real_table_names_still_build_views(raw_name):
    """The QUOTED token form _safe_ident emits must keep working.

    A bare-identifier-only validator would refuse these names and break masked /
    virtual tables whose name is a reserved word or carries punctuation.
    """
    con = duckdb.connect()
    try:
        con.execute("CREATE TABLE src(a int)")
        view = _safe_ident(raw_name)
        sqlquote.create_or_replace_view(con, view, 'SELECT a FROM src')
        # nosemgrep: AEGIS-SAST-001 - test query on a locally validated identifier
        assert con.execute("SELECT count(*) FROM " + view).fetchone()[0] == 0
    finally:
        con.close()


def test_policy_masking_view_uses_the_quoted_token(tmp_path, policy_env):
    """findings 13-15 on the REAL path: masking a reserved-word table.

    ``order`` needs quoting, so the engine hands create_or_replace_view the
    QUOTED token form - and the masking must still apply.
    """
    eng, _ = _make_engine(tmp_path)
    out = eng.query_duckdb(ORDER_SQL, caller=ALICE)
    assert out.column("ssn").to_pylist() == ["***", "***", "***"]


def test_virtual_table_view_is_built_from_its_definition(tmp_path, monkeypatch):
    """finding 16: CREATE OR REPLACE VIEW for a virtual table still builds."""
    _seed(tmp_path / "data")
    cat = tmp_path / "catalog.yaml"
    cat.write_text(
        yaml.safe_dump(
            {
                "tables": {
                    "vw_orders": {
                        "description": "planned orders",
                        "definition": "SELECT id, kind FROM work_order WHERE kind = 'a'",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SQLHANDLER_CATALOG", str(cat))
    eng = SqlEngine(HygieneProvider(tmp_path / "data"), cache_ttl=0, cache_dir=str(tmp_path))
    out = eng.query_duckdb("SELECT * FROM vw_orders ORDER BY id")
    assert out.column("id").to_pylist() == [0, 2]


def test_describe_select_describes_and_refuses_injection():
    """finding 12: DESCRIBE is built from validated dotted identifiers."""
    con = duckdb.connect()
    try:
        con.execute("CREATE TABLE t(a int, b varchar)")
        assert [r[0] for r in sqlquote.describe_select(con, 't')] == ['a', 'b']
        assert [r[0] for r in sqlquote.describe_select(con, 'main.t')] == ['a', 'b']
        with pytest.raises(ValueError):
            sqlquote.describe_select(con, 't; DROP TABLE t; --')
    finally:
        con.close()


# ---------------------------------------------------------------------------
# finding 17: the caller-SQL EXPLAIN execute is guarded locally
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE TABLE pwned(a int)",
        "INSERT INTO work_order VALUES (9)",
        "SELECT 1; DROP TABLE work_order",
    ],
)
def test_explain_plan_refuses_non_select_sql_itself(tmp_path, sql):
    """The raw execute refuses a write even when _explain_plan is called direct.

    The guarantee must hold AT the execute, not only in explain_query: an
    EXPLAIN of a write (EXPLAIN ANALYZE would EXECUTE it) is refused by the
    same parser rule run_sql applies.
    """
    eng, _ = _make_engine(tmp_path)
    out = eng._explain_plan(sql, None, None)
    assert out["tree"] is None
    assert "not allowed" in (out["error"] or "").lower()


def test_explain_plan_refuses_engine_internal_relations(tmp_path):
    """...and the same assertion keeps the masking base relation unreachable."""
    eng, _ = _make_engine(tmp_path)
    out = eng._explain_plan("SELECT * FROM __sqlhandler_base_deadbeef", None, None)
    assert out["tree"] is None
    assert "internal relations" in (out["error"] or "").lower()


# ---------------------------------------------------------------------------
# finding 61: query memory keeps the shape, never the literals
# ---------------------------------------------------------------------------


def test_query_memory_never_records_literal_values(tmp_path):
    """The persisted pattern carries no data value."""
    eng, _ = _make_engine(tmp_path)
    secret = "ssn-000-11-2222"
    eng.query_duckdb("SELECT id FROM work_order WHERE ssn = '" + secret + "'")
    entry = eng.query_memory()[-1]
    assert secret not in entry["sql"]
    assert "WHERE ssn = '?'" in entry["sql"]
    assert entry["sql"].startswith("SELECT id FROM work_order")


def test_query_memory_resource_render_has_no_literal(tmp_path):
    """...and the MCP resource that re-serves it is equally clean."""
    eng, _ = _make_engine(tmp_path)
    eng.query_duckdb("SELECT 'top-secret' AS s")
    text = mcp_resources._query_memory_text(eng)
    assert "top-secret" not in text
    assert "'?'" in text


@pytest.mark.parametrize(
    "sql,expected",
    [
        ("SELECT 'a' FROM t", "SELECT '?' FROM t"),
        ("SELECT 'it''s' FROM t", "SELECT '?' FROM t"),
        ('SELECT "my col" FROM t', 'SELECT "my col" FROM t'),
        ("SELECT 1 -- it's prose\n", "SELECT 1 -- it's prose\n"),
        ("SELECT $$secret$$", "SELECT $$?$$"),
        ("SELECT 'unterminated", "SELECT '?'"),
        ("SELECT E'it\\'s' FROM t", "SELECT E'?' FROM t"),
    ],
)
def test_redaction_keeps_the_query_shape(sql, expected):
    assert _redact_sql_literals(sql) == expected


def test_result_cache_still_keys_on_the_raw_sql(tmp_path, monkeypatch):
    """Redaction is DISPLAY-only: the cache identity keeps the literal text."""
    monkeypatch.setenv("SQLHANDLER_RESULT_CACHE_TTL", "3600")
    eng, _ = _make_engine(tmp_path)
    sql = "SELECT id FROM work_order WHERE ssn = 'ssn-000'"
    eng.query_duckdb(sql)
    before = eng.cache_stats()["result_cache"]["hits"]
    eng.query_duckdb(sql)
    assert eng.cache_stats()["result_cache"]["hits"] == before + 1, "literal query stopped caching"


# ---------------------------------------------------------------------------
# finding 55: an unbound caller is the documented internal path - and is LOUD
# ---------------------------------------------------------------------------


def test_unbound_caller_is_the_documented_internal_path_and_is_announced(
    tmp_path, policy_env, caplog, monkeypatch
):
    """The ratified contract, plus the new observability.

    tests/test_preview_fastpath.py::test_no_caller_context_keeps_fastpaths
    ratifies that a caller-less engine call is the internal path, not a policy
    subject: an HTTP request ALWAYS resolves a Caller (anonymous at worst, which
    DOES get the default group). What was missing is visibility, so the trust
    boundary now logs once instead of being silent.
    """
    eng, _ = _make_engine(tmp_path)
    monkeypatch.setattr(engine_module, "_unbound_caller_warned", False)
    with caplog.at_level(logging.WARNING, logger="sqlhandler.engine"):
        raw = eng.query_duckdb("SELECT id, ssn FROM work_order ORDER BY id")
    assert raw.column("ssn").to_pylist() == ["ssn-000", "ssn-001", "ssn-002"]
    assert len([r for r in caplog.records if "no caller is bound" in r.getMessage()]) == 1
    with caplog.at_level(logging.WARNING, logger="sqlhandler.engine"):
        eng.query_duckdb("SELECT count(*) FROM work_order")
    assert len([r for r in caplog.records if "no caller is bound" in r.getMessage()]) == 1


def test_anonymous_caller_gets_the_default_group(tmp_path, policy_env):
    """A RESOLVED anonymous caller (what every request carries) is masked."""
    eng, _ = _make_engine(tmp_path)
    anonymous = Caller(cls="anonymous", via="anonymous")
    out = eng.query_duckdb(ORDER_SQL, caller=anonymous)
    assert out.column("ssn").to_pylist() == ["***", "***", "***"]


def test_column_stats_cannot_be_injected_through_a_column_name():
    """finding 11: the staged TEMP TABLE body is built from QUOTED identifiers.

    A poisoned column name must be an unknown-identifier ERROR, never DDL.
    """
    from sqlhandler.engine import _column_stats_queries

    con = duckdb.connect()
    try:
        con.register("t", pa.table({"x": [1, 2, 3]}))
        with pytest.raises(duckdb.Error):
            _column_stats_queries(con, 't', 'x; CREATE TABLE pwned(a int); --', 4, 2, 'int64')
        assert "pwned" not in _tables(con)
    finally:
        con.close()


def test_masked_profile_and_column_stats_use_the_masking_view(tmp_path, policy_env):
    """findings 13-14: profiling reads the MASKING VIEW, never the raw dataset."""
    eng, _ = _make_engine(tmp_path)
    prof = eng.profile_table("work_order", caller=ALICE)
    assert "ssn-000" not in json.dumps(prof, default=str)
    with pytest.raises(Exception, match="(?i)masked|does not exist"):
        eng.column_stats("work_order", "ssn", caller=ALICE)
