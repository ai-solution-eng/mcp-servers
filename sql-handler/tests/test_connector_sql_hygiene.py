"""Regression tests for the 2026-12 AEGIS wave — connectors/policy zone.

Findings 18, 19, 20, 21, 29, 33, 37, 41, 43, 44, 49, 57 from scan
``scan_bb8d28491285``. Each test pins the SECURITY PROPERTY, not the
implementation:

* 18/19  the extension LOAD target comes from the fixed internal dict and the
         ``extension_directory`` SET literal doubles quotes - no config value
         can become SQL;
* 20/21  row-filter validation builds its temp table from ESCAPED column
         identifiers and refuses statement separators; a filter is
         binder-validated before it can ride into a WHERE clause;
* 29     ``SQLHANDLER_MASK_HASH_SECRET`` is an env-var NAME, never a credential;
* 33/49  sqlserver TLS REQUIRES a verified server certificate by default, and
         a params pair cannot silently downgrade TLS (explicit env opt-out only);
* 37     a ducklake catalog containing quotes/semicolons cannot terminate the
         ATTACH string literal or append a statement;
* 41     ``SQLHANDLER_SQLITE_ROOT`` opts in to realpath containment (symlink
         escape refused) while the default stays the operator-trust model;
* 43     an UNKEYED hash mask is REFUSED at enforcement (an unkeyed digest of a
         low-entropy value is enumerable) unless the keying secret or the
         explicit legacy env opt-in is set;
* 44     a row filter that could close its composition parenthesis is refused,
         and balanced filters compose to the AND of their restrictions;
* 57     a ``hidden_tables`` deny glob cannot be bypassed by case variation.

Run:  python -m pytest tests/test_connector_sql_hygiene.py -v
"""

from __future__ import annotations

import json
import re

import pytest

from sqlhandler import policy as policy_mod
from sqlhandler.external import (
    _EXTENSIONS,
    ALLOW_INSECURE_TLS_ENV,
    SQLITE_ROOT_ENV,
    AttachSpec,
    apply_external,
    build_attach_sql,
    ensure_extensions,
    parse_attach_config,
)
from sqlhandler.policy import Policy, PolicyError, validate_row_filter


class _FakeCon:
    """Records execute() calls (the LOAD/ATTACH boundary is not under test)."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def execute(self, sql, *args):
        self.calls.append(sql)
        return self


def _sql_literal_value(sql: str) -> tuple[str, str]:
    """Decode the FIRST single-quoted SQL literal: (value, text after it).

    A safe statement has exactly one literal: everything the value contains
    (quotes, semicolons, comments) decodes back as DATA, and the text after the
    closing quote is only the statement's own trailer.
    """
    start = sql.index("'")
    i = start + 1
    buf: list[str] = []
    while i < len(sql):
        if sql[i : i + 2] == "''":  # doubled quote = literal quote
            buf.append("'")
            i += 2
            continue
        if sql[i] == "'":
            return "".join(buf), sql[i + 1 :]
        buf.append(sql[i])
        i += 1
    raise AssertionError(f"unterminated SQL literal: {sql!r}")


def _attach_env(entry: dict, **extra: str) -> dict[str, str]:
    env = {"SQLHANDLER_ATTACH": json.dumps([entry])}
    env.update(extra)
    return env


# ---------------------------------------------------------------------------
# 18/19: LOAD + extension_directory are not SQL sinks
# ---------------------------------------------------------------------------


def test_18_load_target_is_a_fixed_extension_identifier():
    """A LOAD target is an internal-dict identifier, never config text."""
    for ext in _EXTENSIONS.values():
        assert re.fullmatch(r"[A-Za-z0-9_]+", ext), f"LOAD target must be a bare identifier: {ext!r}"
    con = _FakeCon()
    ensure_extensions(con, {"mariadb", "sqlserver"})
    assert con.calls == ["LOAD mysql_scanner", "LOAD mssql"]
    # ...and a type is whitelisted before it can even reach the dict.
    with pytest.raises(ValueError, match="not supported"):
        parse_attach_config(
            _attach_env(
                {
                    "name": "x",
                    "type": "postgres; DROP TABLE lake; --",
                    "host": "h",
                    "database": "d",
                    "password_env": "",
                }
            )
        )


def test_19_extension_directory_quote_is_doubled_not_sql():
    evil = "/data/ext'; DROP TABLE lake; --"
    env = _attach_env(
        {"name": "ops", "type": "postgres", "host": "pg", "database": "opsdb", "user": "ro", "password_env": "PW"},
        SQLHANDLER_DUCKDB_EXTENSION_DIR=evil,
        PW="pw",
    )
    con = _FakeCon()
    apply_external(con, parse_attach_config(env), env)
    assert con.calls[0].startswith("SET extension_directory=")
    value, after = _sql_literal_value(con.calls[0])
    assert value == evil, "the escaped literal must decode back to the operator path"
    assert after.strip() == "", "no statement text may survive outside the literal"


# ---------------------------------------------------------------------------
# 20/21: row_filter validation SQL is escaped + binder-checked
# ---------------------------------------------------------------------------


def test_20_column_identifiers_are_escaped_in_validation_ddl():
    """A column name carrying quotes/comments cannot break the temp-table DDL."""
    assert validate_row_filter("1=1", ['x" AS "y --'], "t") == "1=1"


def test_21_row_filter_is_binder_validated_and_separators_refused():
    """The filter is real SQL text: bound against columns, single statement."""
    assert validate_row_filter("a = 1", ["a"], "t") == "a = 1"
    with pytest.raises(PolicyError, match="does not bind"):
        validate_row_filter("nosuchcolumn = 1", ["a"], "t")
    with pytest.raises(PolicyError, match="does not parse"):
        validate_row_filter("1=1; DROP TABLE __pf", ["a"], "t")


# ---------------------------------------------------------------------------
# 29: the secret constant is an env-var NAME
# ---------------------------------------------------------------------------


def test_29_mask_hash_secret_constant_is_a_lookup_name():
    assert policy_mod.MASK_HASH_SECRET_ENV == "SQLHANDLER_MASK_HASH_SECRET"
    assert policy_mod.mask_hash_secret({policy_mod.MASK_HASH_SECRET_ENV: "  key  "}) == "key"
    assert policy_mod.mask_hash_secret({}) == ""


# ---------------------------------------------------------------------------
# 33/49: TLS posture is explicit, verified by default, never silently downgraded
# ---------------------------------------------------------------------------


def _sqlserver_spec() -> AttachSpec:
    return AttachSpec(name="ops", type="sqlserver", host="h", port=1433, database="db", user="u", password_env="")


def test_33_sqlserver_verifies_the_server_certificate_by_default(monkeypatch):
    monkeypatch.delenv(ALLOW_INSECURE_TLS_ENV, raising=False)
    dsn = build_attach_sql(_sqlserver_spec(), "pw")
    assert "Encrypt=yes" in dsn, "TLS must be required"
    assert "TrustServerCertificate=no" in dsn, "the certificate must be VERIFIED by default"


def test_33_self_signed_acceptance_needs_the_explicit_opt_out(monkeypatch):
    monkeypatch.setenv(ALLOW_INSECURE_TLS_ENV, "1")
    dsn = build_attach_sql(_sqlserver_spec(), "pw")
    assert "TrustServerCertificate=yes" in dsn


def test_49_params_cannot_downgrade_tls_without_the_explicit_opt_out():
    base = {
        "name": "ops",
        "type": "postgres",
        "host": "pg",
        "database": "opsdb",
        "user": "ro",
        "password_env": "",
        "params": {"sslmode": "disable"},
    }
    with pytest.raises(ValueError, match="weaken TLS"):
        parse_attach_config(_attach_env(base))
    # the same env flag that allows self-signed servers is the only opt-out
    assert parse_attach_config(_attach_env(base, **{ALLOW_INSECURE_TLS_ENV: "1"}))[0].params == (("sslmode", "disable"),)
    # ...and TLS-STRENGTHENING params are always accepted
    hardened = {**base, "params": {"sslmode": "verify-full"}}
    assert parse_attach_config(_attach_env(hardened))[0].params == (("sslmode", "verify-full"),)
    # an explicit sqlserver certificate-trust override is a downgrade too
    tls_off = {
        "name": "ops",
        "type": "sqlserver",
        "host": "h",
        "database": "db",
        "user": "u",
        "password_env": "",
        "params": {"trustservercertificate": "yes"},
    }
    with pytest.raises(ValueError, match="weaken TLS"):
        parse_attach_config(_attach_env(tls_off))


# ---------------------------------------------------------------------------
# 37: ducklake catalog cannot break out of the ATTACH literal
# ---------------------------------------------------------------------------


def test_37_ducklake_catalog_cannot_terminate_the_attach_literal():
    catalog = "sqlite:/tmp/cat.db'; DROP TABLE lake; --"
    spec = AttachSpec(name="dl", type="ducklake", host="", port=0, database="", user="", password_env="", catalog=catalog)
    sql = build_attach_sql(spec, None)
    assert sql.count("ATTACH") == 1
    value, after = _sql_literal_value(sql)
    assert value == f"ducklake:{catalog}", "every quote/semicolon stays INSIDE the literal"
    assert "DROP TABLE" not in after, "no injected statement may survive outside the literal"
    assert after.strip() == 'AS "dl" (READ_ONLY)', after


# ---------------------------------------------------------------------------
# 41: sqlite path containment is an explicit opt-in (realpath, symlink-safe)
# ---------------------------------------------------------------------------


def _sqlite_entry(path) -> dict:
    return {"name": "s", "type": "sqlite", "database": str(path)}


def test_41_sqlite_root_refuses_paths_outside_it(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    with pytest.raises(ValueError, match="outside SQLHANDLER_SQLITE_ROOT"):
        parse_attach_config(_attach_env(_sqlite_entry("/etc/passwd"), **{SQLITE_ROOT_ENV: str(root)}))
    inside = root / "db.sqlite"
    assert parse_attach_config(_attach_env(_sqlite_entry(inside), **{SQLITE_ROOT_ENV: str(root)}))[0].database == str(inside)


def test_41_sqlite_root_refuses_a_symlink_escape(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    link = root / "escape"
    link.symlink_to("/etc/passwd")
    with pytest.raises(ValueError, match="outside SQLHANDLER_SQLITE_ROOT"):
        parse_attach_config(_attach_env(_sqlite_entry(link), **{SQLITE_ROOT_ENV: str(root)}))


def test_41_sqlite_containment_is_opt_in_operator_trust_model():
    # UNSET (default): attach config is operator config — the path is trusted
    # exactly like host/credentials, so the historical behaviour is unchanged.
    (spec,) = parse_attach_config(_attach_env(_sqlite_entry("/var/lib/app.db")))
    assert spec.database == "/var/lib/app.db"


# ---------------------------------------------------------------------------
# 43: unkeyed hash masks are enumerable -> refused at enforcement
# ---------------------------------------------------------------------------


def _hash_mask_policy(mask: str = "hash") -> Policy:
    return Policy(groups={"g": {"tables": {"t/*": {"column_masks": {"ssn": mask}}}}})


def test_43_unkeyed_hash_mask_is_refused_at_enforcement(monkeypatch):
    monkeypatch.delenv(policy_mod.MASK_HASH_SECRET_ENV, raising=False)
    monkeypatch.delenv(policy_mod.MASK_HASH_ALLOW_UNKEYED_ENV, raising=False)
    with pytest.raises(PolicyError, match="UNKEYED hash column mask"):
        _hash_mask_policy().rule_for_table("t/one", "one", ("g",))


def test_43_keyed_hash_mask_still_applies(monkeypatch):
    monkeypatch.setenv(policy_mod.MASK_HASH_SECRET_ENV, "k")
    monkeypatch.delenv(policy_mod.MASK_HASH_ALLOW_UNKEYED_ENV, raising=False)
    assert _hash_mask_policy().rule_for_table("t/one", "one", ("g",)).column_masks == {"ssn": "hash"}


def test_43_legacy_unkeyed_opt_out_keeps_the_old_behaviour(monkeypatch):
    monkeypatch.delenv(policy_mod.MASK_HASH_SECRET_ENV, raising=False)
    monkeypatch.setenv(policy_mod.MASK_HASH_ALLOW_UNKEYED_ENV, "1")
    assert _hash_mask_policy().rule_for_table("t/one", "one", ("g",)).column_masks == {"ssn": "hash"}


def test_43_redact_masks_never_need_a_key(monkeypatch):
    monkeypatch.delenv(policy_mod.MASK_HASH_SECRET_ENV, raising=False)
    monkeypatch.delenv(policy_mod.MASK_HASH_ALLOW_UNKEYED_ENV, raising=False)
    assert _hash_mask_policy("redact").rule_for_table("t/one", "one", ("g",)).column_masks == {"ssn": "redact"}


# ---------------------------------------------------------------------------
# 44: composed row filters are AND-ed, never neutralisable by a breakout
# ---------------------------------------------------------------------------


def test_44_a_filter_cannot_neutralise_another_groups_filter():
    pol = Policy(
        groups={
            "a": {"tables": {"t/*": {"row_filter": "kind != 'secret'"}}},
            "b": {"tables": {"t/*": {"row_filter": "1=1) OR (TRUE"}}},
        }
    )
    with pytest.raises(PolicyError, match="parenthesis"):
        pol.rule_for_table("t/one", "one", ("a", "b"))


def test_44_balanced_filters_compose_to_the_and_of_their_restrictions():
    pol = Policy(
        groups={
            "a": {"tables": {"t/*": {"row_filter": "kind != 'secret'"}}},
            "b": {"tables": {"t/*": {"row_filter": "status IN ('a','b')"}}},
        }
    )
    assert pol.rule_for_table("t/one", "one", ("a", "b")).row_filter == (
        "(kind != 'secret') AND (status IN ('a','b'))"
    )


@pytest.mark.parametrize(
    "flt",
    [
        r"kind <> E'it\'s'",  # E-string backslash escape
        "kind <> $$a)b$$",  # dollar quoting
        "kind <> $tag$a)b$tag$",
        "a = 1 /* a ) comment */",  # block comment (DuckDB nests these)
        "a = 1 /* o /* i */ ) */",
        "a = 1 -- )\n AND b = 2",  # line comment
        "kind <> 'it''s'",  # doubled-quote escape
    ],
)
def test_44_duckdb_valid_filter_forms_are_not_falsely_refused(flt):
    """The composition guard must understand every literal form DuckDB does."""
    pol = Policy(groups={"g": {"tables": {"t/*": {"row_filter": flt}}}})
    assert pol.rule_for_table("t/one", "one", ("g",)).row_filter == flt


# ---------------------------------------------------------------------------
# 57: a deny glob cannot be bypassed by case variation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["payroll", "Payroll", "PAYROLL"])
def test_57_hidden_deny_glob_covers_every_case_variant(name):
    pol = Policy(groups={"g": {"hidden_tables": ["payroll*"], "tables": {}}})
    assert pol.rule_for_table(f"s/{name}", name, ("g",)).hidden is True
