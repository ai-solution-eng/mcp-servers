"""Regression tests for the review-driven follow-ups of the 2026-12 AEGIS wave.

Two review flags (review-factual, 2026-12-10) needed code rather than a report edit:

* the DESCRIBE relation path must keep accepting an ALREADY double-quoted part (the form
  ``engine._safe_ident`` produces) instead of refusing it - an external table whose name
  needs quoting stays describable, and the part is still validated as an identifier token;
* the attach TLS-downgrade refusal list now covers the libpq ``prefer`` and the generic
  ``ssl_verify`` / ``tls_verify`` / ``verify`` / ``trust_server_certificate`` spellings, so
  the docstring claim (TLS cannot be silently disabled or unverified) matches the code.

Run:  python -m pytest tests/test_review_followups_20261210.py -v
"""

from __future__ import annotations

import json

import pytest

from sqlhandler import sqlquote
from sqlhandler.external import parse_attach_config


def _attach_env(entry: dict, **extra: str) -> dict[str, str]:
    env = {"SQLHANDLER_ATTACH": json.dumps([entry])}
    env.update(extra)
    return env


def test_quote_qualified_keeps_an_already_quoted_part():
    """A pre-quoted relation part is passed through, not refused (describe_table)."""
    assert sqlquote.quote_qualified('ops."my-table"') == '"ops"."my-table"'
    assert sqlquote.quote_qualified("ops.pg_catalog.pg_type") == '"ops"."pg_catalog"."pg_type"'


@pytest.mark.parametrize("bad", ['ops."x"; DROP TABLE y; --"', "ops..x", "ops.x y", "", ".", "ops."])
def test_quote_qualified_still_refuses_injection(bad: str):
    with pytest.raises(ValueError):
        sqlquote.quote_qualified(bad)


@pytest.mark.parametrize(
    "params",
    [
        {"sslmode": "prefer"},
        {"ssl_verify": "false"},
        {"verify": "0"},
        {"trust_server_certificate": "yes"},
    ],
)
def test_tls_weakening_params_are_refused(params: dict):
    base = {
        "name": "ops",
        "type": "postgres",
        "host": "pg",
        "database": "db",
        "user": "ro",
        "password_env": "",
        "params": params,
    }
    with pytest.raises(ValueError, match="weaken TLS"):
        parse_attach_config(_attach_env(base))


def test_tls_strengthening_params_still_accepted():
    base = {
        "name": "ops",
        "type": "postgres",
        "host": "pg",
        "database": "db",
        "user": "ro",
        "password_env": "",
        "params": {"sslmode": "verify-full"},
    }
    assert parse_attach_config(_attach_env(base))[0].params == (("sslmode", "verify-full"),)