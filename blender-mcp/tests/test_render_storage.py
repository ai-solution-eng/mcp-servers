"""Unit tests for blender_mcp.render_storage (S3 upload + presigned links).

Offline: config/TTL/prefix parsing is pure; publish() uses a fake client; the
presign-URL shape test builds a REAL boto3 client because generate_presigned_url
is a local computation (no network) -- so path-style, SigV4 and host binding are
proven against botocore itself.

Run: python -m pytest tests/test_render_storage.py -q
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from blender_mcp import render_storage

BASE = {
    "BLENDER_MCP_S3_ENDPOINT": "http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333",
    "BLENDER_MCP_S3_PUBLIC_ENDPOINT": "https://seaweedfs-s3.pcai-se-ai-application.hst.rdlabs.hpecorp.net",
    "BLENDER_MCP_S3_BUCKET": "blender-renders",
    "BLENDER_MCP_S3_PREFIX": "renders/",
    "BLENDER_MCP_S3_ACCESS_KEY": "test-access",
    "BLENDER_MCP_S3_SECRET_KEY": "test-secret",
    "BLENDER_MCP_S3_LINK_TTL_SECONDS": "600",
}
REQUIRED = [
    "BLENDER_MCP_S3_ENDPOINT",
    "BLENDER_MCP_S3_BUCKET",
    "BLENDER_MCP_S3_ACCESS_KEY",
    "BLENDER_MCP_S3_SECRET_KEY",
]


# ---------------------------------------------------------------------------
# config_from_env
# ---------------------------------------------------------------------------


def test_no_s3_env_means_disabled() -> None:
    assert render_storage.config_from_env({}) is None
    assert render_storage.from_env({}) is None


@pytest.mark.parametrize("missing", REQUIRED)
def test_partial_config_raises_and_names_the_missing_var(missing: str) -> None:
    env = dict(BASE)
    env.pop(missing)
    with pytest.raises(render_storage.RenderStorageError) as exc:
        render_storage.config_from_env(env)
    text = str(exc.value)
    assert "partially configured" in text
    assert missing in text
    # The other secrets/values must not be echoed back.
    assert "test-secret" not in text
    assert "test-access" not in text


def test_only_endpoint_set_is_partial_not_disabled() -> None:
    # An operator who has started configuring S3 must be told what is missing;
    # silently degrading to "off" would hide the broken config.
    env = {"BLENDER_MCP_S3_ENDPOINT": BASE["BLENDER_MCP_S3_ENDPOINT"]}
    with pytest.raises(render_storage.RenderStorageError, match="BLENDER_MCP_S3_BUCKET"):
        render_storage.config_from_env(env)


def test_malformed_endpoints_raise() -> None:
    with pytest.raises(render_storage.RenderStorageError, match="BLENDER_MCP_S3_ENDPOINT must start with"):
        render_storage.config_from_env(dict(BASE, BLENDER_MCP_S3_ENDPOINT="seaweedfs-s3:8333"))
    with pytest.raises(render_storage.RenderStorageError, match="BLENDER_MCP_S3_PUBLIC_ENDPOINT must start with"):
        render_storage.config_from_env(dict(BASE, BLENDER_MCP_S3_PUBLIC_ENDPOINT="ftp://public.example.test"))


def test_defaults_endpoint_trim_public_fallback_and_prefix() -> None:
    env = {
        "BLENDER_MCP_S3_ENDPOINT": "http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333/",
        "BLENDER_MCP_S3_BUCKET": "blender-renders",
        "BLENDER_MCP_S3_ACCESS_KEY": "a",
        "BLENDER_MCP_S3_SECRET_KEY": "s",
    }
    cfg = render_storage.config_from_env(env)
    assert cfg is not None
    assert cfg.endpoint == "http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333"
    assert cfg.public_endpoint == cfg.endpoint  # public falls back to the cluster endpoint
    assert cfg.prefix == "renders/"  # blank/unset -> default, never bucket root
    assert cfg.link_ttl_seconds == 3600
    assert cfg.bucket == "blender-renders"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", "renders/"),
        ("/", "renders/"),
        ("blender", "blender/"),
        ("/blender/renders/", "blender/renders/"),
        ("  blender/renders  ", "blender/renders/"),
    ],
)
def test_prefix_normalisation(raw: str, expected: str) -> None:
    cfg = render_storage.config_from_env(dict(BASE, BLENDER_MCP_S3_PREFIX=raw))
    assert cfg is not None and cfg.prefix == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", 3600),
        ("0", 3600),
        ("-5", 3600),
        ("not-a-number", 3600),
        ("5", 60),
        ("60", 60),
        ("600", 600),
        ("604800", 604800),
        ("999999999", 604800),
    ],
)
def test_link_ttl_bounds(raw: str, expected: int) -> None:
    cfg = render_storage.config_from_env(dict(BASE, BLENDER_MCP_S3_LINK_TTL_SECONDS=raw))
    assert cfg is not None and cfg.link_ttl_seconds == expected


def test_env_independent_of_process_environment(monkeypatch) -> None:
    # config_from_env(env) must not read os.environ when an explicit mapping is given.
    monkeypatch.setenv("BLENDER_MCP_S3_BUCKET", "from-process-env")
    cfg = render_storage.config_from_env(BASE)
    assert cfg is not None and cfg.bucket == "blender-renders"
    assert render_storage.config_from_env({}) is None


# ---------------------------------------------------------------------------
# publish / presign
# ---------------------------------------------------------------------------


class _FakeClient:
    def __init__(self) -> None:
        self.puts: list[dict] = []
        self.presigns: list[dict] = []

    def put_object(self, **kwargs):
        self.puts.append(kwargs)
        return {"ETag": '"fake"'}

    def generate_presigned_url(self, operation, Params=None, ExpiresIn=None, HttpMethod=None):
        self.presigns.append(
            {"operation": operation, "Params": Params, "ExpiresIn": ExpiresIn, "HttpMethod": HttpMethod}
        )
        return f"https://public.test/{Params['Bucket']}/{Params['Key']}?X-Amz-Expires={ExpiresIn}"


def _storage(env=None):
    cfg = render_storage.config_from_env(env or BASE)
    assert cfg is not None
    clients: dict[str, _FakeClient] = {}
    calls: list[str] = []

    def factory(config, *, endpoint):
        calls.append(endpoint)
        return clients.setdefault(endpoint, _FakeClient())

    return render_storage.S3RenderStorage(cfg, client_factory=factory), cfg, clients, calls


def test_publish_uploads_cluster_side_and_presigns_for_public_host() -> None:
    storage, cfg, clients, calls = _storage()
    png = b"\x89PNG\r\n\x1a\n" + b"fake-png-body"
    published = storage.publish(png, "camera-20261218T160000Z-0123abcd.png")

    assert published.bucket == "blender-renders"
    assert published.key == "renders/camera-20261218T160000Z-0123abcd.png"
    assert published.link == (
        "https://public.test/blender-renders/renders/camera-20261218T160000Z-0123abcd.png?X-Amz-Expires=600"
    )
    assert published.expires_in_seconds == 600
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", published.expires_at)
    got = datetime.strptime(published.expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    delta = got - datetime.now(UTC)
    assert timedelta(seconds=540) < delta <= timedelta(seconds=601)

    # Upload client is built for the in-cluster endpoint; signing client for the
    # public endpoint (a URL signed for one host fails on the other).
    assert calls == [cfg.endpoint, cfg.public_endpoint]
    cluster = clients[cfg.endpoint]
    assert cluster.puts == [
        {
            "Bucket": "blender-renders",
            "Key": "renders/camera-20261218T160000Z-0123abcd.png",
            "Body": png,
            "ContentType": "image/png",
        }
    ]
    assert cluster.presigns == []
    public = clients[cfg.public_endpoint]
    assert public.puts == []
    assert public.presigns == [
        {
            "operation": "get_object",
            "Params": {"Bucket": "blender-renders", "Key": "renders/camera-20261218T160000Z-0123abcd.png"},
            "ExpiresIn": 600,
            "HttpMethod": "GET",
        }
    ]


def test_publish_sanitises_the_filename_into_the_prefix() -> None:
    storage, _cfg, _clients, _calls = _storage()
    published = storage.publish(b"png", "../../etc/evil")
    assert published.key == "renders/evil.png"  # path components dropped + .png added
    assert published.link.endswith("/blender-renders/renders/evil.png?X-Amz-Expires=600")

    other, _cfg, _clients, _calls = _storage(dict(BASE, BLENDER_MCP_S3_PREFIX=""))
    blank_prefix = other.publish(b"png", "snapshot.png")
    assert blank_prefix.key == "renders/snapshot.png"  # blank prefix still defaults

    empty, _cfg, _clients, _calls = _storage()
    assert empty.publish(b"png", "").key == "renders/render.png"


def test_upload_client_error_maps_to_actionable_message_without_secrets() -> None:
    storage, _cfg, _clients, _calls = _storage()
    storage._client_factory = lambda config, *, endpoint: _RaisingClient(
        ClientError({"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}, "PutObject")
    )
    with pytest.raises(render_storage.RenderStorageError) as exc:
        storage.publish(b"png", "x.png")
    text = str(exc.value)
    assert text == "S3 upload failed for blender-renders/renders/x.png: AccessDenied: Access Denied"
    assert "test-secret" not in text and "test-access" not in text


def test_upload_transport_error_maps_to_actionable_message() -> None:
    storage, _cfg, _clients, _calls = _storage()
    storage._client_factory = lambda config, *, endpoint: _RaisingClient(
        EndpointConnectionError(endpoint_url="http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333")
    )
    with pytest.raises(render_storage.RenderStorageError) as exc:
        storage.publish(b"png", "x.png")
    text = str(exc.value)
    assert text.startswith("S3 upload failed for blender-renders/renders/x.png:")
    assert "Could not connect" in text


def test_unexpected_upload_failure_is_wrapped() -> None:
    storage, _cfg, _clients, _calls = _storage()
    storage._client_factory = lambda config, *, endpoint: _RaisingClient(RuntimeError("socket closed"))
    with pytest.raises(
        render_storage.RenderStorageError, match="S3 upload failed for blender-renders/renders/x.png: socket closed"
    ):
        storage.publish(b"png", "x.png")


def test_presign_failure_is_reported_as_a_presign_error() -> None:
    class _PresignFails(_FakeClient):
        def generate_presigned_url(self, *args, **kwargs):
            raise EndpointConnectionError(endpoint_url="https://public.test")

    storage, _cfg, _clients, _calls = _storage()
    clients: dict[str, _FakeClient] = {}

    def factory(config, *, endpoint):
        if endpoint == storage.config.endpoint:
            return clients.setdefault(endpoint, _FakeClient())
        return _PresignFails()

    storage._client_factory = factory
    with pytest.raises(render_storage.RenderStorageError) as exc:
        storage.publish(b"png", "x.png")
    text = str(exc.value)
    assert text.startswith("S3 presign failed for blender-renders/renders/x.png:")
    # The object IS in the bucket; only the link could not be minted.
    assert len(clients[storage.config.endpoint].puts) == 1


# ---------------------------------------------------------------------------
# real boto3 presign (local computation, no network)
# ---------------------------------------------------------------------------


def test_real_boto3_presign_is_path_style_sigv4_and_host_bound() -> None:
    cfg = render_storage.config_from_env(BASE)
    assert cfg is not None

    public = render_storage.build_client(cfg, endpoint=cfg.public_endpoint)
    url = public.generate_presigned_url(
        "get_object",
        Params={"Bucket": "blender-renders", "Key": "renders/x.png"},
        ExpiresIn=600,
        HttpMethod="GET",
    )
    assert url.startswith(
        "https://seaweedfs-s3.pcai-se-ai-application.hst.rdlabs.hpecorp.net/blender-renders/renders/x.png?"
    )
    # Path-style: the bucket is the first path segment, never a subdomain.
    assert "blender-renders.seaweedfs-s3" not in url
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in url
    assert "X-Amz-Expires=600" in url
    assert "X-Amz-Signature=" in url
    assert "us-east-1" in url  # fixed SigV4 credential scope

    cluster = render_storage.build_client(cfg, endpoint=cfg.endpoint)
    cluster_url = cluster.generate_presigned_url(
        "get_object",
        Params={"Bucket": "blender-renders", "Key": "renders/x.png"},
        ExpiresIn=600,
        HttpMethod="GET",
    )
    assert cluster_url.startswith("http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333/blender-renders/renders/x.png?")
    # Host-bound: the two signatures differ because the Host is signed.
    assert cluster_url != url


class _RaisingClient:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def put_object(self, **kwargs):
        raise self._exc

    def generate_presigned_url(self, *args, **kwargs):
        raise self._exc
