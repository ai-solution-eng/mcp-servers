"""Tests for the BlenderMCP /mcp API-key gate, caller attribution, health probes,
DNS-rebinding Host allowlist and main() wiring.

Auth is MANDATORY in the chart (BLENDER_MCP_API_KEYS + BLENDER_MCP_API_KEYS_FILE
wired unconditionally from the operator's Secret); locally, no keys means open
dev mode exactly like the rest of the fleet (mcp_auth semantics).  The auth
middleware protects ONLY the /mcp prefix — /health, /healthz and (when enabled)
/metrics stay key-free for probes and the ServiceMonitor.

Run: python -m pytest tests/test_auth.py -q
"""

from __future__ import annotations

import hashlib
import json
import sys
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

import mcp_auth
from blender_mcp import server
from mcp_fleet_common.audit import verify_audit_chain

PING = {"jsonrpc": "2.0", "method": "ping", "id": 1}
MCP_ACCEPT = {"Accept": "application/json, text/event-stream"}
DEV_HOST = "localhost:8000"
KEY = "test-key-abc123"
ENV_VARS = (
    "MCP_API_KEYS",
    server.BLENDER_MCP_API_KEYS_ENV,
    "MCP_API_KEYS_FILE",
    "BLENDER_MCP_API_KEYS_FILE",
    "MCP_HOSTNAME",
    "MCP_EXTRA_ALLOWED_HOSTS",
)
EXTRA_SCALARS = (
    "BLENDER_MCP_METRICS_ENABLED",
    "BLENDER_MCP_AUDIT_ENABLED",
    "BLENDER_MCP_AUDIT_FILE",
)


@pytest.fixture()
def auth_env(monkeypatch, tmp_path):
    for var in ENV_VARS + EXTRA_SCALARS:
        monkeypatch.delenv(var, raising=False)
    data = tmp_path / "data"
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(data))
    return SimpleNamespace(data=data, tmp=tmp_path)


def build_app(transports=None):
    # None -> the server's default: BOTH transports (streamable-http + sse)
    return server._build_http_app(transports)


def _ping(client, headers=None, host=DEV_HOST):
    return client.post("/mcp", json=PING, headers={"Host": host, **MCP_ACCEPT, **(headers or {})})


def _tool_call(client, name, arguments=None, headers=None, host=DEV_HOST):
    body = {"jsonrpc": "2.0", "method": "tools/call", "id": 7, "params": {"name": name, "arguments": arguments or {}}}
    return client.post("/mcp", json=body, headers={"Host": host, **MCP_ACCEPT, **(headers or {})})


def _audit_entries(data) -> list[dict]:
    path = data / ".audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _key_fp(key: str) -> str:
    return "sha256:" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------------------
# Health probes (always public)
# ---------------------------------------------------------------------------


def test_health_probes_are_public_and_share_payload(auth_env) -> None:
    with TestClient(build_app()) as client:
        for path in ("/health", "/healthz"):
            response = client.get(path)
            assert response.status_code == 200
            assert response.json() == {"status": "ok", "server": "blender-mcp"}


def test_health_probes_stay_public_when_keys_configured(auth_env, monkeypatch) -> None:
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, KEY)
    with TestClient(build_app()) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/healthz").status_code == 200
        assert _ping(client).status_code == 401


def test_app_assembly_is_auth_wrapped_and_has_mcp_routes(auth_env) -> None:
    app = build_app()
    assert type(app).__name__ == "_CallerAuditMiddleware"
    assert isinstance(app.app, mcp_auth.ApiKeyAuthMiddleware)
    paths = {getattr(route, "path", None) for route in app.routes}
    assert {"/health", "/healthz", "/mcp"} <= paths
    # no CORSMiddleware anywhere in the Starlette stack (fleet audit S-6)
    inner = app.app.app
    middleware_types = [type(m.cls).__name__ for m in getattr(inner, "user_middleware", [])]
    assert "CORSMiddleware" not in middleware_types


def test_build_http_app_creates_data_dirs(auth_env) -> None:
    assert not auth_env.data.exists()
    build_app()
    for sub in ("scenes", "renders", ".tmp"):
        assert (auth_env.data / sub).is_dir()


# ---------------------------------------------------------------------------
# Key gate: open when unset; MCP_API_KEYS / BLENDER_MCP_API_KEYS union
# ---------------------------------------------------------------------------


def test_open_when_no_keys_configured(auth_env) -> None:
    with TestClient(build_app()) as client:
        assert _ping(client).status_code == 200


def test_universal_key_gates_only_mcp(auth_env, monkeypatch) -> None:
    monkeypatch.setenv("MCP_API_KEYS", "uni-k")
    with TestClient(build_app()) as client:
        response = _ping(client)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert "unauthorized" in response.json()["error"]
        assert _ping(client, {"X-API-Key": "uni-k"}).status_code == 200
        assert _ping(client, {"Authorization": "Bearer uni-k"}).status_code == 200
        assert _ping(client, {"X-API-Key": "wrong"}).status_code == 401
        assert _ping(client, {"Authorization": "Bearer wrong"}).status_code == 401
        # non-/mcp paths are not gated by the middleware (404, not 401)
        assert client.get("/health").status_code == 200
        assert client.get("/nope").status_code == 404
        assert client.get("/mcp").status_code in (401, 405)


def test_server_alias_key(auth_env, monkeypatch) -> None:
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, "sx-k")
    with TestClient(build_app()) as client:
        assert _ping(client, {"X-API-Key": "sx-k"}).status_code == 200
        assert _ping(client, {"Authorization": "Bearer sx-k"}).status_code == 200
        assert _ping(client, {"X-API-Key": "nope"}).status_code == 401


def test_union_and_rotation(auth_env, monkeypatch) -> None:
    monkeypatch.setenv("MCP_API_KEYS", "old-key")
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, "new-key")
    with TestClient(build_app()) as client:
        assert _ping(client, {"X-API-Key": "old-key"}).status_code == 200
        assert _ping(client, {"X-API-Key": "new-key"}).status_code == 200
        assert _ping(client, {"X-API-Key": "other"}).status_code == 401
        # drop the old key: rotation completes with no restart
        monkeypatch.setenv("MCP_API_KEYS", "new-key")
        assert _ping(client, {"X-API-Key": "old-key"}).status_code == 401
        assert _ping(client, {"X-API-Key": "new-key"}).status_code == 200


def test_comma_separated_keys_within_one_var(auth_env, monkeypatch) -> None:
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, "key-a,key-b, key-c")
    with TestClient(build_app()) as client:
        for key in ("key-a", "key-b", "key-c"):
            assert _ping(client, {"X-API-Key": key}).status_code == 200, key
        assert _ping(client, {"X-API-Key": "key-d"}).status_code == 401


# ---------------------------------------------------------------------------
# BLENDER_MCP_API_KEYS_FILE channel (chart mounts the Secret as a key file)
# ---------------------------------------------------------------------------


def test_key_file_channel_is_live_and_wins_over_env(auth_env, monkeypatch, tmp_path) -> None:
    keyfile = tmp_path / "api-keys"
    keyfile.write_text("key-one\n", encoding="utf-8")
    monkeypatch.setenv("BLENDER_MCP_API_KEYS", "env-key")
    monkeypatch.setenv("BLENDER_MCP_API_KEYS_FILE", str(keyfile))
    with TestClient(build_app()) as client:
        # the file is the authoritative source: env snapshot key is not accepted
        assert _ping(client, {"X-API-Key": "key-one"}).status_code == 200
        assert _ping(client, {"X-API-Key": "env-key"}).status_code == 401
        # rotate the mounted file in place (mtime/size change) -> new key live
        keyfile.write_text("key-two-longer\n", encoding="utf-8")
        assert _ping(client, {"X-API-Key": "key-two-longer"}).status_code == 200
        assert _ping(client, {"X-API-Key": "key-one"}).status_code == 401
        # emptying the file is an authoritative revocation, not "open"
        keyfile.write_text("", encoding="utf-8")
        assert _ping(client, {"X-API-Key": "key-two-longer"}).status_code == 401
        assert _ping(client, {"X-API-Key": "env-key"}).status_code == 401


def test_missing_key_file_falls_back_to_env(auth_env, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("BLENDER_MCP_API_KEYS", "env-key")
    monkeypatch.setenv("BLENDER_MCP_API_KEYS_FILE", str(tmp_path / "does-not-exist"))
    with TestClient(build_app()) as client:
        assert _ping(client, {"X-API-Key": "env-key"}).status_code == 200
        assert _ping(client, {"X-API-Key": "nope"}).status_code == 401


# ---------------------------------------------------------------------------
# Caller attribution into the hash-chained audit trail
# ---------------------------------------------------------------------------


def test_call_audit_carries_caller_fingerprint_not_the_key(auth_env, monkeypatch) -> None:
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, KEY)
    with TestClient(build_app()) as client:
        # execute_blender_code is disabled by default -> audited refusal, no addon needed
        response = _tool_call(client, "execute_blender_code", {"code": 'print("hi")'}, {"X-API-Key": KEY})
        assert response.status_code == 200
        body = response.json()
        assert body["result"]["isError"] is False
        assert body["result"]["content"][0]["text"].startswith("Error: execute_blender_code is disabled.")
        # Bearer auth resolves the same caller
        response = _tool_call(
            client, "reset_scene", {}, {"Authorization": f"Bearer {KEY}"}
        )
        assert response.status_code == 200
    entries = _audit_entries(auth_env.data)
    assert len(entries) == 2
    for entry in entries:
        caller = entry["caller"]
        assert caller["key_fp"] == _key_fp(KEY)
        assert caller["client"].startswith("testclient:")
        assert "name" not in caller and "via" not in caller
        assert "ts" in entry and entry["ts"].endswith("Z")
    assert entries[0]["event"] == "code_exec"
    assert entries[0]["ok"] is False and entries[0]["reason"] == "disabled"
    assert entries[1]["event"] == "scene_reset"
    assert entries[1]["ok"] is False and entries[1]["reason"] == "confirm_required"
    report = verify_audit_chain(str(auth_env.data / ".audit.jsonl"))
    assert report["ok"] is True, report
    assert report["entries"] == 2
    raw = (auth_env.data / ".audit.jsonl").read_text(encoding="utf-8")
    assert KEY not in raw, "raw API key leaked into the audit trail"
    assert "print(" not in raw


def test_rejected_request_writes_no_audit_entry(auth_env, monkeypatch) -> None:
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, KEY)
    with TestClient(build_app()) as client:
        assert _tool_call(client, "execute_blender_code", {"code": "print(1)"}, {"X-API-Key": "wrong"}).status_code == 401
        assert _tool_call(client, "execute_blender_code", {"code": "print(1)"}).status_code == 401
    assert _audit_entries(auth_env.data) == []


def test_caller_context_is_cleared_after_request(auth_env, monkeypatch) -> None:
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, KEY)
    from mcp_fleet_common import audit as fleet_audit

    with TestClient(build_app()) as client:
        assert _tool_call(client, "execute_blender_code", {"code": "print(1)"}, {"X-API-Key": KEY}).status_code == 200
    assert fleet_audit.CALLER_CONTEXT.get() is None


# ---------------------------------------------------------------------------
# DNS-rebinding Host allowlist (mcp_auth.transport_security_from_env)
# ---------------------------------------------------------------------------


def test_transport_security_off_by_default(auth_env) -> None:
    assert mcp_auth.transport_security_from_env() is None


def test_transport_security_allowlist_includes_hostname_and_service(auth_env, monkeypatch) -> None:
    monkeypatch.setenv("MCP_HOSTNAME", "blender-mcp.example.com")
    monkeypatch.setenv(
        "MCP_EXTRA_ALLOWED_HOSTS", "blender-mcp-service.blender-mcp.svc.cluster.local:*"
    )
    settings = mcp_auth.transport_security_from_env()
    assert settings is not None
    assert settings.enable_dns_rebinding_protection is True
    assert "blender-mcp.example.com" in settings.allowed_hosts
    assert "blender-mcp-service.blender-mcp.svc.cluster.local:*" in settings.allowed_hosts
    assert "localhost:*" in settings.allowed_hosts
    assert "127.0.0.1:*" in settings.allowed_hosts
    assert "https://blender-mcp.example.com" in settings.allowed_origins


def test_dns_rebinding_rejects_unknown_host(auth_env, monkeypatch) -> None:
    monkeypatch.setenv("MCP_HOSTNAME", "blender-mcp.example.com")
    monkeypatch.setenv(
        "MCP_EXTRA_ALLOWED_HOSTS", "blender-mcp-service.blender-mcp.svc.cluster.local:*"
    )
    monkeypatch.setattr(server, "_mcp_transport_security", mcp_auth.transport_security_from_env())
    monkeypatch.setenv(server.BLENDER_MCP_API_KEYS_ENV, KEY)
    app = build_app()
    with TestClient(app) as client:
        # rebound/unknown Host is rejected before auth
        assert _ping(client, {"X-API-Key": KEY}, host="evil.example.com").status_code == 421
        assert _ping(client, {"X-API-Key": KEY}, host="blender-mcp.example.com").status_code == 200
        assert (
            _ping(
                client,
                {"X-API-Key": KEY},
                host="blender-mcp-service.blender-mcp.svc.cluster.local:9104",
            ).status_code
            == 200
        )
        assert _ping(client, {"X-API-Key": KEY}, host="localhost:9104").status_code == 200


# ---------------------------------------------------------------------------
# Combined sse + streamable-http app + transport selection
# ---------------------------------------------------------------------------


def test_default_app_serves_both_transports(auth_env) -> None:
    app = build_app(None)  # default: streamable-http + sse
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert _ping(client).status_code == 200
        paths = {getattr(route, "path", None) for route in app.routes}
        assert "/mcp" in paths
        # the SSE message endpoint is mounted at /messages (Starlette Mount path is /messages)
        assert any((getattr(route, "path", None) or "").startswith("/messages") for route in app.routes)


def test_sse_only_app_builds_and_serves_health(auth_env) -> None:
    app = build_app({"sse"})
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/healthz").status_code == 200


def test_unknown_or_empty_transport_is_rejected(auth_env) -> None:
    with pytest.raises(ValueError):
        server._build_http_app({"websocket"})
    with pytest.raises(ValueError):
        server._build_http_app(set())


# ---------------------------------------------------------------------------
# main() wiring: stdio vs HTTP, --transport/--host/--port bounds
# ---------------------------------------------------------------------------


def test_main_stdio_calls_mcp_run(auth_env, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(server.mcp, "run", lambda **kwargs: calls.append(kwargs))
    monkeypatch.setattr(sys, "argv", ["blender-mcp"])
    server.main()
    assert calls == [{"transport": "stdio"}]


def test_main_http_defaults(auth_env, monkeypatch) -> None:
    import uvicorn

    calls = {}

    def fake_run(app, host=None, port=None, **kwargs):
        calls.update(app=app, host=host, port=port)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    monkeypatch.setenv("MCP_API_KEYS", "a-key")
    monkeypatch.setattr(sys, "argv", ["blender-mcp", "--transport", "streamable-http"])
    server.main()
    assert calls["host"] == "127.0.0.1"
    assert calls["port"] == 9104
    assert type(calls["app"]).__name__ == "_CallerAuditMiddleware"


def test_main_http_explicit_both_transports(auth_env, monkeypatch) -> None:
    import uvicorn

    calls = {}

    def fake_run(app, host=None, port=None, **kwargs):
        calls.update(app=app, host=host, port=port)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    monkeypatch.setenv("MCP_API_KEYS", "a-key")
    monkeypatch.setattr(
        sys, "argv", ["blender-mcp", "--transport", "streamable-http", "sse", "--host", "0.0.0.0", "--port", "9104"]
    )
    server.main()
    assert calls["host"] == "0.0.0.0"
    assert calls["port"] == 9104


def test_main_warns_loudly_when_open(auth_env, monkeypatch, capsys) -> None:
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, host=None, port=None, **kw: None)
    monkeypatch.setattr(sys, "argv", ["blender-mcp", "--transport", "streamable-http"])
    server.main()
    captured = capsys.readouterr()
    assert "WARNING" in captured.out
    assert "blender-mcp" in captured.out
    assert "OPEN" in captured.out


def test_main_rejects_mixed_stdio_and_http(auth_env, monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["blender-mcp", "--transport", "stdio", "sse"])
    with pytest.raises(SystemExit):
        server.main()
