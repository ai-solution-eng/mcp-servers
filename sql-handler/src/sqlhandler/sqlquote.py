"""Safe construction of the DuckDB statements that cannot be fully parameterised.

Almost every statement the engine builds is parameterised: caller data travels
as ``?`` markers, so no value can change a statement's text. One
family still has to interpolate an IDENTIFIER, which no bind marker can
carry:

* ``SET <name> = <value>`` - the setting NAME is an identifier position and
  accepts no parameter marker (the engine also still carries fallbacks for
  builds without ``allowed_directories`` / ``enable_external_access``). The VALUE is
  escaped here as a literal rather than bound: ``SET x = ?`` does bind on the
  pinned 1.5.5 (verified), but escaping keeps the emitted SQL byte-identical
  to the pre-hardening form on every build the ``duckdb>=1.0.0`` floor allows, so a
  version difference can never change a configured setting's text.
* DDL over a relation name - ``CREATE OR REPLACE VIEW <name> AS (...)``,
  ``CREATE OR REPLACE TEMP TABLE <name> AS (...)``,
  ``DESCRIBE SELECT * FROM <alias.table>``.

Those statements therefore HAVE to interpolate text, which is exactly the shape
AEGIS-SAST-001 (CWE-89) flags. This module is the one place that does it, and it
makes the interpolation injection-proof rather than merely reviewed:

* :func:`quote_string` wraps a value in a single-quoted DuckDB literal and
  doubles every embedded ``'`` - the only escape a DuckDB string literal has (a
  backslash is a literal character, not an escape; live-verified on duckdb
  1.5.5).
* :func:`quote_ident` accepts only a bare identifier and returns it
  double-quoted; :func:`_ident_token` additionally accepts the already-quoted
  form ``engine._safe_ident`` produces. Text that is not an identifier is
  REFUSED (``ValueError``), never escaped: a name that cannot be an identifier
  is a bug or an attack, not a table.
* :func:`current_setting` reads a setting through a plain bound parameter, so
  even the read side builds no SQL text.

Why this matters here (it is not a theoretical CWE-89): DuckDB's ``execute``
runs multi-statement text, so the pre-hardening f-string
``SET temp_directory='{value}'`` with
``value = "/tmp/x'; CREATE TABLE pwned(a int); --"`` EXECUTED the injected
``CREATE TABLE``. :func:`set_setting` with the same value only sets the setting.
Both halves are covered by ``tests/test_engine_sql_hygiene.py``.
"""

from __future__ import annotations

import re

#: A bare identifier part: the only text allowed in an identifier position. As
#: lenient as the engine's historical validation (``external._IDENT_RE``) so a
#: name that resolved before still resolves - validation only ever REFUSES text
#: that has no business being an identifier.
_IDENT_PART_RE = re.compile(r"^[A-Za-z0-9_]+$")

#: The double-quoted identifier form ``engine._safe_ident`` produces (for a name
#: needing quotes: a reserved word, a leading digit, punctuation).
_QUOTED_IDENT_RE = re.compile(r'^(?:"(?:[^"]|"")*)"$')


def quote_string(value: str) -> str:
    """``value`` as a single-quoted, escaped DuckDB string literal."""
    if not isinstance(value, str):
        raise TypeError(f"SQL literal must be a string, not {type(value).__name__}")
    if "\x00" in value:
        raise ValueError("refusing to embed a NUL byte in a SQL literal")
    return "'" + value.replace("'", "''") + "'"


def quote_ident(name: str) -> str:
    """``name`` as a double-quoted DuckDB identifier (validated, never escaped)."""
    if not isinstance(name, str) or not _IDENT_PART_RE.match(name):
        raise ValueError(f"refusing to interpolate {name!r} as a SQL identifier")
    return '"' + name + '"'


def quote_qualified(name: str) -> str:
    """A dotted relation name (alias.table / alias.schema.table), quoted part by part.

    A part that is ALREADY a double-quoted identifier (the form
    engine._safe_ident produces for a name that needs quoting - an external
    table called my-table, say) is passed through after the same validation; a
    bare part is quoted here. Either way every emitted part is a validated
    identifier token, so no part can end the statement it is placed in.
    """
    parts = name.split(".") if isinstance(name, str) else []
    if not parts or not all(parts):
        raise ValueError(f"refusing to interpolate {name!r} as a SQL relation name")
    quoted: list[str] = []
    for part in parts:
        if _QUOTED_IDENT_RE.match(part):
            quoted.append(part)
        elif _IDENT_PART_RE.match(part):
            quoted.append('"' + part + '"')
        else:
            raise ValueError(f"refusing to interpolate {name!r} as a SQL relation name")
    return ".".join(quoted)


def _ident_token(token: str) -> str:
    """An identifier TOKEN that is already safe SQL text (bare or quoted).

    ``engine._safe_ident`` returns either a bare identifier or a double-quoted
    one, and both forms are safe to concatenate. Anything else - a quote
    breakout, a semicolon, a comment - is refused, so the token can never end
    the statement it is placed in.
    """
    if not isinstance(token, str):
        raise TypeError(f"SQL identifier must be a string, not {type(token).__name__}")
    if not (_IDENT_PART_RE.match(token) or _QUOTED_IDENT_RE.match(token)):
        raise ValueError(f"refusing to interpolate {token!r} as a SQL identifier")
    return token


def _literal(value) -> str:
    """A Python value as an injection-proof SQL literal (str/int/bool/list)."""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(int(value))
    if isinstance(value, str):
        return quote_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_literal(item) for item in value) + "]"
    raise TypeError(f"unsupported SQL setting value: {type(value).__name__}")


def current_setting(con, name: str):
    """One DuckDB setting's value, read through a BOUND parameter.

    ``WHERE name = ?`` puts the setting name in a value position, so the read
    side builds no SQL text at all (the historical f-string form was
    AEGIS-SAST-001 finding 3). Returns the value as ``duckdb_settings()``
    reports it (textual: '32' where current_setting() gives 32) - every caller
    in the engine stringifies it anyway - or None when the setting is unknown.
    """
    row = con.execute("SELECT value FROM duckdb_settings() WHERE name = ?", [name]).fetchone()
    return row[0] if row else None


def set_setting(con, name: str, value) -> None:
    """Run ``SET <name> = <value>`` with the name validated and the value escaped.

    The engine's DuckDB knobs (temp_directory, memory_limit, threads,
    allowed_directories, max_temp_directory_size) come from configuration - an
    env var or a cgroup-derived budget - and were interpolated with f-strings
    until this module existed. DuckDB executes multi-statement text, so a quote
    in a configured value was enough to append a statement.
    """
    setting = str(name)
    if not _IDENT_PART_RE.match(setting):
        raise ValueError(f"refusing to interpolate {name!r} as a DuckDB setting name")
    # SET has no bind marker for its identifier, so the text is a validated
    # setting name plus a _literal()-escaped value.
    # nosemgrep: AEGIS-SAST-001 - validated setting name + escaped literal value
    con.execute(f"SET {setting} = {_literal(value)}")


def create_or_replace_view(con, view: str, select_sql: str) -> None:
    """``CREATE OR REPLACE VIEW <view> AS (<select_sql>)``.

    ``view`` is an identifier token (see :func:`_ident_token`); ``select_sql`` is
    SQL the engine composed from quoted identifiers (a policy mask or a virtual
    table definition), never caller input.
    """
    # A view name is an identifier (unbindable); _ident_token validates it and
    # select_sql is engine-composed SQL.
    # nosemgrep: AEGIS-SAST-001 - validated identifier token + engine-composed body
    con.execute(f"CREATE OR REPLACE VIEW {_ident_token(view)} AS ({select_sql})")


def create_or_replace_temp_table(con, name: str, select_sql: str) -> None:
    """``CREATE OR REPLACE TEMP TABLE <name> AS (<select_sql>)`` (same contract)."""
    # A table name is an identifier (unbindable); _ident_token validates it and
    # select_sql is engine-composed SQL.
    # nosemgrep: AEGIS-SAST-001 - validated identifier token + engine-composed body
    con.execute(f"CREATE OR REPLACE TEMP TABLE {_ident_token(name)} AS ({select_sql})")


def describe_select(con, qualified: str) -> list:
    """Rows of ``DESCRIBE SELECT * FROM <qualified>`` (bind-only; reads no data)."""
    # A relation name is an identifier (unbindable); quote_qualified() validates
    # every dotted part, so no SQL can be appended through it.
    # nosemgrep: AEGIS-SAST-001 - validated dotted identifier, no caller text
    return con.execute(f"DESCRIBE SELECT * FROM {quote_qualified(qualified)}").fetchall()
