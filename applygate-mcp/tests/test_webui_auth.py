"""App-level contract for the KEYED console (fleet pattern: workbench / K8S-MCP).

The HTML shell (/, /ui) is deliberately PUBLIC-BUT-INERT: it is inert markup
that must load for the console to render its API-key unlock bar. Every /api/*
data route is keyed by the SAME middleware as /mcp, so an unauthenticated
caller gets 401 before any handler (and therefore before any kube-apiserver
dry-run) is reached.

These tests drive the REAL assembled app — server._build_http_app() — not
webui.build_ui_routes(). The gate lives in the middleware, so the direct-routes
harness used by test_webui.py cannot observe it; that is why this file exists.

Run:
    cd /home/andrew/Code/HPE/mcp_servers/applygate_mcp && \
    python -m pytest tests/test_webui_auth.py -v
"""

import pytest
from starlette.testclient import TestClient

from applygate_mcp import server

KEY = {"X-API-Key": "k1"}

# Every read-only data route the console drives. /api/plan is POST-only and is
# exercised separately; /api/resource_status would reach the cluster, so it is
# only probed on the gate (401) side here, never keyed.
API_GET_PATHS = (
    "/api/status",
    "/api/policy",
    "/api/audit",
    "/api/audit/verify",
    "/api/resource_status?namespace=team-a&kind=ConfigMap&name=c",
)


@pytest.fixture()
def app(monkeypatch, tmp_path):
    # Transport security adopts the fleet helper (see tests/test_auth.py): in
    # dev mode it loopback-protects, and TestClient addresses the app as
    # `testserver`, so pin that as the allowed Host.
    monkeypatch.setenv("MCP_EXTRA_ALLOWED_HOSTS", "testserver")
    monkeypatch.setenv(server.APPLYGATE_API_KEYS_ENV, "k1")
    monkeypatch.setenv("APPLYGATE_AUDIT_FILE", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("APPLYGATE_ALLOWED_NAMESPACES", raising=False)
    return server._build_http_app()


def test_every_api_route_is_keyed(app):
    """No /api/* payload is reachable without the key (the alias invariant)."""
    with TestClient(app) as c:
        for path in API_GET_PATHS:
            r = c.get(path)
            assert r.status_code == 401, f"{path} should be 401, got {r.status_code}"
            assert "allowed_namespaces" not in r.text and "audit_file" not in r.text


def test_status_with_key_returns_payload(app):
    with TestClient(app) as c:
        assert c.get("/api/status").status_code == 401
        r = c.get("/api/status", headers=KEY)
        assert r.status_code == 200
        assert r.json()["server"] == "applygate-mcp"


def test_policy_with_key_returns_payload(app):
    with TestClient(app) as c:
        assert c.get("/api/policy").status_code == 401
        r = c.get("/api/policy", headers=KEY)
        assert r.status_code == 200
        assert "hard_refusals" in r.json()


def test_audit_with_key_returns_payload(app):
    with TestClient(app) as c:
        assert c.get("/api/audit").status_code == 401
        r = c.get("/api/audit", headers=KEY)
        assert r.status_code == 200
        assert r.json()["exists"] is False  # fresh tmp file, not an error


def test_plan_endpoint_is_keyed(app):
    """The unauthenticated dry-run amplifier must be gated, and the gate must
    answer before the body is even parsed."""
    body = {"namespace": "team-a", "manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n"}
    with TestClient(app) as c:
        assert c.post("/api/plan", json=body).status_code == 401
        # Keyed: the handler is reached and rejects the bad body (400, not 401,
        # and never a kube-apiserver call).
        r = c.post("/api/plan", content=b"not json", headers=KEY)
        assert r.status_code == 400


def test_shell_is_public_and_carries_the_unlock_bar(app):
    """The shell must stay reachable keyless, and it must actually contain the
    unlock bar — otherwise the console could never be unlocked."""
    with TestClient(app) as c:
        for path in ("/", "/ui"):
            r = c.get(path)
            assert r.status_code == 200, path
            for marker in ('id="authbar"', 'id="api-key-input"', 'id="api-key-save"',
                           "APPLYGATE_API_KEYS", "sessionStorage"):
                assert marker in r.text, f"{path} missing {marker}"
            # The sessionStorage key NAME may appear; the key itself never does.
            assert "applygate-key" in r.text


def test_mcp_remains_keyed(app):
    """Regression guard: the write path is still gated (unchanged behaviour)."""
    with TestClient(app) as c:
        assert c.get("/mcp").status_code == 401


def test_no_key_configured_is_still_open_dev_mode(app, monkeypatch):
    """Local dev (no key env) must keep working: the whole point of the
    middleware passthrough. Documented, deliberate, and warned about at boot."""
    monkeypatch.delenv(server.APPLYGATE_API_KEYS_ENV, raising=False)
    monkeypatch.delenv("MCP_API_KEYS", raising=False)
    with TestClient(app) as c:
        assert c.get("/api/status").status_code == 200

