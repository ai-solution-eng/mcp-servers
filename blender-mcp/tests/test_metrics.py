"""Tests for the BlenderMCP /metrics endpoint (additive, chart-gated default OFF).

Contract being pinned:
* DEFAULT OFF: with BLENDER_MCP_METRICS_ENABLED unset (the chart default —
  metrics.enabled: false renders no env), the assembled app has NO /metrics
  route and nothing else changes.
* ON: the route serves the Prometheus text exposition and the per-tool
  counters increment as MCP tool calls flow through mcp.call_tool — including
  failures reported as strings ("Error: ..." and "Rejected by safe mode - ...").
* /metrics is key-free when enabled even with API keys configured (the auth
  gate protects only the /mcp prefix) — scrapeable like the probes.
* Bounded, non-sensitive labels: known tool names plus "unknown" only; no
  arguments, paths, scene names, env values or code text are exported.

Run: python -m pytest tests/test_metrics.py -q
"""

from __future__ import annotations

import asyncio
import re
from contextlib import contextmanager

import pytest
from starlette.testclient import TestClient

from blender_mcp import server

PING = {"jsonrpc": "2.0", "method": "ping", "id": 1}
MCP_ACCEPT = {"Accept": "application/json, text/event-stream"}
DEV_HOST = "localhost:8000"
CLEAN_VARS = (
    "MCP_API_KEYS",
    server.BLENDER_MCP_API_KEYS_ENV,
    "MCP_API_KEYS_FILE",
    "BLENDER_MCP_API_KEYS_FILE",
    "MCP_HOSTNAME",
    "MCP_EXTRA_ALLOWED_HOSTS",
    "BLENDER_MCP_AUDIT_FILE",
    "BLENDER_MCP_AUDIT_ENABLED",
    "BLENDER_MCP_METRICS_ENABLED",
    "BLENDER_MCP_ALLOW_CODE_EXEC",
    "BLENDER_MCP_SAFE_MODE",
)


@contextmanager
def running(monkeypatch, tmp_path, *, enabled, api_key=None):
    for var in CLEAN_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("BLENDER_MCP_AUDIT_ENABLED", "false")
    if enabled:
        monkeypatch.setenv("BLENDER_MCP_METRICS_ENABLED", "1")
    if api_key:
        monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, api_key)
    app = server._build_http_app({"streamable-http"})
    with TestClient(app) as client:
        yield client


def call_tool(name, arguments=None):
    """Drive one tool call through the REAL MCP dispatch (the instrumented seam)."""
    from mcp.client._memory import InMemoryTransport
    from mcp.client.session import ClientSession

    async def run():
        async with InMemoryTransport(server.mcp) as streams, ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            return await session.call_tool(name, arguments or {})

    return asyncio.run(run())


def metric_value(body: str, name: str, **labels):
    for line in body.splitlines():
        if not line.startswith(name + "{"):
            continue
        found = dict(re.findall(r'(\w+)="([^"]*)"', line))
        if all(found.get(k) == v for k, v in labels.items()):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


def delta(metrics_text, tool: str, outcome: str, fn) -> float:
    before = metric_value(metrics_text(), server.mcp_metrics.TOOL_REQUESTS, tool=tool, outcome=outcome)
    fn()
    after = metric_value(metrics_text(), server.mcp_metrics.TOOL_REQUESTS, tool=tool, outcome=outcome)
    return after - before


# ---------------------------------------------------------------------------
# Route gating (default OFF)
# ---------------------------------------------------------------------------


def test_default_off_has_no_metrics_route(monkeypatch, tmp_path) -> None:
    for var in CLEAN_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(tmp_path / "data"))
    app = server._build_http_app({"streamable-http"})
    assert all(getattr(route, "path", None) != "/metrics" for route in app.routes)
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 404


@pytest.mark.parametrize("raw", ["", "0", "false", "no", "off", "FALSE", "maybe"])
def test_falsy_metrics_env_keeps_route_absent(monkeypatch, tmp_path, raw: str) -> None:
    for var in CLEAN_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("BLENDER_MCP_METRICS_ENABLED", raw)
    app = server._build_http_app({"streamable-http"})
    assert all(getattr(route, "path", None) != "/metrics" for route in app.routes)
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 404


@pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "on"])
def test_truthy_metrics_env_serves_route(monkeypatch, tmp_path, raw: str) -> None:
    for var in CLEAN_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("BLENDER_MCP_METRICS_ENABLED", raw)
    app = server._build_http_app({"streamable-http"})
    with TestClient(app) as client:
        response = client.get("/metrics")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/plain")


# ---------------------------------------------------------------------------
# Exposition shape
# ---------------------------------------------------------------------------


def test_enabled_serves_prometheus_exposition(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        response = client.get("/metrics")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/plain")
        body = response.text
    assert server.mcp_metrics.METRIC_PREFIX == "blender_mcp"
    assert server.mcp_metrics.TOOL_REQUESTS == "blender_mcp_tool_requests_total"
    assert "# HELP blender_mcp_tool_requests_total blender-mcp MCP tool calls, by tool and outcome." in body
    assert "# TYPE blender_mcp_tool_requests_total counter" in body


def test_health_and_metrics_public_while_mcp_gated(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True, api_key="scrape-not-needed") as client:
        assert client.get("/metrics").status_code == 200
        assert client.get("/health").status_code == 200
        assert client.get("/healthz").status_code == 200
        ping = client.post("/mcp", json=PING, headers={"Host": DEV_HOST, **MCP_ACCEPT})
        assert ping.status_code == 401
        authed = client.post(
            "/mcp", json=PING, headers={"Host": DEV_HOST, "X-API-Key": "scrape-not-needed", **MCP_ACCEPT}
        )
        assert authed.status_code == 200


# ---------------------------------------------------------------------------
# Counter behaviour
# ---------------------------------------------------------------------------


def test_successful_tool_call_counts_ok(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        body = client.get("/metrics").text
        before = metric_value(body, server.mcp_metrics.TOOL_REQUESTS, tool="list_scenes", outcome="ok")
        call_tool("list_scenes", {})
        after = metric_value(client.get("/metrics").text, server.mcp_metrics.TOOL_REQUESTS, tool="list_scenes", outcome="ok")
    assert after == before + 1.0


def test_disabled_code_exec_counts_error_outcome(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        before = metric_value(
            client.get("/metrics").text,
            server.mcp_metrics.TOOL_REQUESTS,
            tool="execute_blender_code",
            outcome="error",
        )
        result = call_tool("execute_blender_code", {"code": 'print("x")'})
        assert result.content[0].text.startswith("Error: execute_blender_code is disabled.")
        after = metric_value(
            client.get("/metrics").text,
            server.mcp_metrics.TOOL_REQUESTS,
            tool="execute_blender_code",
            outcome="error",
        )
    assert after == before + 1.0


def test_safe_mode_rejection_counts_error_outcome(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
        before = metric_value(
            client.get("/metrics").text,
            server.mcp_metrics.TOOL_REQUESTS,
            tool="execute_blender_code",
            outcome="error",
        )
        result = call_tool("execute_blender_code", {"code": "import os\n"})
        assert result.content[0].text.startswith("Rejected by safe mode - line 1:")
        after = metric_value(
            client.get("/metrics").text,
            server.mcp_metrics.TOOL_REQUESTS,
            tool="execute_blender_code",
            outcome="error",
        )
    assert after == before + 1.0


def test_gate_flags_do_not_leak_into_labels(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
        before = metric_value(
            client.get("/metrics").text, server.mcp_metrics.TOOL_REQUESTS, tool="get_object_info", outcome="error"
        )
        # missing required argument -> MCP-layer validation error, counted as error
        try:
            call_tool("get_object_info", {})
        except Exception:
            pass
        body = client.get("/metrics").text
        after = metric_value(body, server.mcp_metrics.TOOL_REQUESTS, tool="get_object_info", outcome="error")
        assert after == before + 1.0
        assert 'tool="unknown"' not in body


def test_unknown_tool_name_collapses_to_unknown_label(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        body = client.get("/metrics").text
        before = metric_value(body, server.mcp_metrics.TOOL_REQUESTS, tool="unknown", outcome="error")
        try:
            call_tool("no_such_tool_zzz_probe", {})
        except Exception:
            pass
        body = client.get("/metrics").text
        after = metric_value(body, server.mcp_metrics.TOOL_REQUESTS, tool="unknown", outcome="error")
        assert after == before + 1.0
        assert "no_such_tool_zzz_probe" not in body


def test_instrument_is_idempotent(monkeypatch, tmp_path) -> None:
    assert server.mcp._mcp_metrics_instrumented is True
    with running(monkeypatch, tmp_path, enabled=True) as client:
        before = metric_value(client.get("/metrics").text, server.mcp_metrics.TOOL_REQUESTS, tool="list_scenes", outcome="ok")
        server.mcp_metrics.instrument(server.mcp, error_result=lambda result: False)
        server.mcp_metrics.instrument(server.mcp)
        call_tool("list_scenes", {})
        after = metric_value(client.get("/metrics").text, server.mcp_metrics.TOOL_REQUESTS, tool="list_scenes", outcome="ok")
    assert after == before + 1.0


# ---------------------------------------------------------------------------
# No sensitive data in the exposition
# ---------------------------------------------------------------------------


def test_export_contains_no_arguments_paths_names_or_code(monkeypatch, tmp_path) -> None:
    with running(monkeypatch, tmp_path, enabled=True) as client:
        scenes = tmp_path / "data" / "scenes"
        scenes.mkdir(parents=True, exist_ok=True)
        (scenes / "secret-scene-name.blend").write_bytes(b"x")
        call_tool("list_scenes", {})
        call_tool("execute_blender_code", {"code": 'print("SECRET_CODE_123")'})
        body = client.get("/metrics").text
    assert "secret-scene-name" not in body
    assert "SECRET_CODE_123" not in body
    assert str(tmp_path) not in body
    assert "print(" not in body
    data_lines = [line for line in body.splitlines() if line and not line.startswith("#")]
    assert data_lines, "expected at least one counter sample"
    for line in data_lines:
        # Label order differs by backend (prometheus_client sorts labels
        # alphabetically; the dependency-free fallback keeps the declared
        # order), so parse the label set rather than matching one order.
        # prometheus_client also emits the *_created gauge series for a
        # Counter; the dependency-free fallback emits only *_total.
        match = re.fullmatch(
            r'blender_mcp_tool_requests_(?:total|created)\{([^}]*)\} ([0-9.eE+\-]+)', line
        )
        assert match, f"unexpected exposition line: {line!r}"
        labels = dict(re.findall(r'(\w+)="([^"]*)"', match.group(1)))
        assert set(labels) == {"tool", "outcome"}, labels
        assert re.fullmatch(r"[a-z_]+", labels["tool"]), labels
        assert labels["outcome"] in {"ok", "error"}, labels
