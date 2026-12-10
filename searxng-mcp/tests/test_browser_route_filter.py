"""Wave-7 hardening: the browser route filter is an SSRF guard, not an
optimization, and it must survive a DNS-rebinding navigation.

DNS-free on purpose: every URL-policy call is stubbed at the module attribute
(``searxng_mcp.url_policy``) and the CDP connection is replaced by a fake, so
these run with no resolver, no playwright and no browser sidecar.
"""

import asyncio

import pytest

from searxng_mcp import url_policy
from searxng_mcp.browser_client import BrowserClient, BrowserError

PUBLIC_URL = "https://example.com/page"


class _FakeRequest:
    def __init__(self, url: str, resource_type: str):
        self.url = url
        self.resource_type = resource_type


class _FakeRoute:
    def __init__(self, url: str, resource_type: str):
        self.request = _FakeRequest(url, resource_type)
        self.aborted = False
        self.continued = False

    async def abort(self) -> None:
        self.aborted = True

    async def continue_(self) -> None:
        self.continued = True


class _FakeResponse:
    status = 200


class _FakePage:
    def __init__(self, final_url: str):
        self._final_url = final_url
        self.waited_ms = 0

    async def goto(self, url: str, **kwargs):
        return _FakeResponse()

    async def wait_for_timeout(self, ms: int) -> None:
        self.waited_ms = ms

    async def content(self) -> str:
        return "<html><body>rendered</body></html>"

    async def title(self) -> str:
        return "t"

    @property
    def url(self) -> str:
        return self._final_url


class _FakeContext:
    def __init__(self, page: _FakePage):
        self._page = page
        self.route_calls = []

    async def route(self, pattern: str, handler) -> None:
        self.route_calls.append((pattern, handler))

    async def new_page(self) -> _FakePage:
        return self._page

    async def close(self) -> None:
        return None


class _FakeBrowser:
    def __init__(self, context: _FakeContext):
        self._context = context

    def is_connected(self) -> bool:
        return True

    async def new_context(self, **kwargs) -> _FakeContext:
        return self._context


def _client(page, *, block_resources, monkeypatch, validate=None):
    """A BrowserClient whose browser is a fake — no CDP, no playwright, no DNS."""
    client = BrowserClient(block_resources=block_resources, extra_wait_ms=0)
    context = _FakeContext(page)
    client._browser = _FakeBrowser(context)  # type: ignore[assignment]
    if validate is None:

        async def validate(url, *, for_browser=False):
            return None

    monkeypatch.setattr(url_policy, "validate_fetch_url_async", validate)
    return client, context


def test_route_filter_installed_even_when_resource_blocking_disabled(monkeypatch):
    """BROWSER_BLOCK_RESOURCES=false is a speed knob, never a security switch."""
    page = _FakePage(PUBLIC_URL)
    client, context = _client(page, block_resources=False, monkeypatch=monkeypatch)

    asyncio.run(client._render_once(PUBLIC_URL, screenshot=False, full_page=False))

    assert [pattern for pattern, _ in context.route_calls] == ["**/*"]
    assert context.route_calls[0][1] == client._route_filter


def test_route_filter_resolves_document_requests_and_blocks_private_targets(monkeypatch):
    """A public NAME that resolves into pod-local space must be aborted."""
    client = BrowserClient(block_resources=False)

    async def deny(url, *, for_browser=False):
        raise url_policy.UrlPolicyError("blocked by the fetch SSRF policy: private/internal address 127.0.0.1")

    monkeypatch.setattr(url_policy, "validate_fetch_url_async", deny)

    document = _FakeRoute("https://rebind.example/x", "document")
    image = _FakeRoute("https://example.com/a.png", "image")
    asyncio.run(client._route_filter(document))
    asyncio.run(client._route_filter(image))

    assert document.aborted is True
    # block_resources=False still means "let images through"
    assert image.continued is True


def test_route_filter_keeps_name_checks_and_image_blocking(monkeypatch):
    async def allow(url, *, for_browser=False):
        return None

    monkeypatch.setattr(url_policy, "validate_fetch_url_async", allow)
    client = BrowserClient(block_resources=True)

    cdp = _FakeRoute("http://127.0.0.1:9222/json", "document")
    image = _FakeRoute("https://example.com/a.png", "image")
    page = _FakeRoute("https://example.com/index.html", "document")
    for route in (cdp, image, page):
        asyncio.run(client._route_filter(route))

    assert cdp.aborted is True  # loopback literal, refused before any DNS
    assert image.aborted is True  # block_resources=True still blocks images
    assert page.continued is True and page.aborted is False


def test_render_refuses_a_navigation_that_landed_in_blocked_space(monkeypatch):
    """A redirect into the pod-local CDP endpoint must not yield a body."""
    page = _FakePage("http://127.0.0.1:9222/json")
    client, _ = _client(page, block_resources=True, monkeypatch=monkeypatch)

    with pytest.raises(BrowserError, match="SSRF policy blocked a redirect"):
        asyncio.run(client._render_once(PUBLIC_URL, screenshot=False, full_page=False))
