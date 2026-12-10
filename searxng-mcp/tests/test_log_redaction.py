"""Wave-7 hardening: proxy credentials must never reach the container log."""

from searxng_mcp.server import _log_proxy_env, _redacted_proxy


def test_proxy_credentials_are_redacted():
    out = _redacted_proxy("http://svc:s3cr3t@proxy.corp.example:8080")
    assert "s3cr3t" not in out
    assert "svc" not in out.split("@")[0]
    assert out == "http://***:***@proxy.corp.example:8080"


def test_proxy_without_credentials_is_unchanged():
    assert _redacted_proxy("http://proxy.corp.example:8080") == "http://proxy.corp.example:8080"
    assert _redacted_proxy("socks5://127.0.0.1:1080") == "socks5://127.0.0.1:1080"


def test_unparsable_proxy_url_is_not_echoed():
    assert _redacted_proxy("http://u:p@host:notaport") == "<set, unparsable>"


def test_startup_banner_never_prints_the_secret(monkeypatch, capsys):
    monkeypatch.setenv("HTTPS_PROXY", "http://svc:s3cr3t@proxy.corp.example:8080")
    monkeypatch.setenv("http_proxy", "")
    _log_proxy_env()
    err = capsys.readouterr().err
    assert "s3cr3t" not in err
    assert "***:***@proxy.corp.example:8080" in err
