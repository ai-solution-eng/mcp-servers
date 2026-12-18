"""S3-compatible render storage for look() links.

WHY (2026-12-18): returning a render as an inline base64 image content block
puts 100k+ characters of PNG into the tool result (the default 768px render was
~352k chars through the PCAI gateway relay and was truncated).  The render
already lands on the /data PVC; this module mirrors it into the fleet's
S3-compatible object store (SeaweedFS) and mints a time-limited presigned GET
link instead.  A caller that genuinely needs the pixels can still ask for the
inline image with look(base64=true); the default path keeps bytes out of the
model context.

Configuration comes from the environment PER CALL (same discipline as the other
BLENDER_MCP_* flags: tests and local runs retarget without reimporting; in a pod
the env is a start-up snapshot).  Storage is DISABLED (None) unless all four
required values are present: endpoint, bucket, access key, secret key; a
PARTIAL config is a misconfiguration and raises, so look() can say so instead of
pretending storage is off.

The store is contacted directly at the in-cluster endpoint with path-style
addressing and SigV4 (SeaweedFS and every S3-compatible gateway expect that;
the fleet's SeaweedFS host has no wildcard DNS, so virtual-hosted style fails at
DNS).  Presigned links are signed for the PUBLIC endpoint when one is configured
so a browser can open them; signing is local and makes NO network call.  A
presigned URL is a capability URL: anyone holding it can fetch the object until
it expires, which is why the TTL is bounded and configurable.

Secrets never appear in results or logs: config errors name the missing env
var, S3 errors name the bucket/key, never the credentials.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger("blender-mcp")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

S3_ENDPOINT_ENV = "BLENDER_MCP_S3_ENDPOINT"
S3_PUBLIC_ENDPOINT_ENV = "BLENDER_MCP_S3_PUBLIC_ENDPOINT"
S3_BUCKET_ENV = "BLENDER_MCP_S3_BUCKET"
S3_PREFIX_ENV = "BLENDER_MCP_S3_PREFIX"
S3_ACCESS_KEY_ENV = "BLENDER_MCP_S3_ACCESS_KEY"  # secret-scan:allow (env-var NAME, not a credential)
S3_SECRET_KEY_ENV = "BLENDER_MCP_S3_SECRET_KEY"  # secret-scan:allow (env-var NAME, not a credential)
S3_LINK_TTL_ENV = "BLENDER_MCP_S3_LINK_TTL_SECONDS"

#: Key prefix when BLENDER_MCP_S3_PREFIX is unset/blank.  Blank means the
#: default, not the bucket root: an accidental empty value must not scatter
#: renders across the bucket's top level.
DEFAULT_PREFIX = "renders/"
#: Presigned-link lifetime.  3600s matches the fleet's SeaweedFS MCP ceiling
#: (presignMaxTtlSeconds); SigV4 itself allows up to 7 days.
DEFAULT_LINK_TTL_SECONDS = 3600
MIN_LINK_TTL_SECONDS = 60
MAX_LINK_TTL_SECONDS = 604800  # SigV4 X-Amz-Expires hard ceiling (7 days)
#: SigV4 region.  SeaweedFS and MinIO accept any value; keep it fixed so
#: clients stay comparable (a drift to another region produces no error at all,
#: only a signature mismatch in some setups).
DEFAULT_REGION = "us-east-1"
CONTENT_TYPE_PNG = "image/png"


class RenderStorageError(RuntimeError):
    """An operator/model-actionable render-storage failure.

    The message is safe to return in a tool result: it names env vars, buckets
    and keys, never credentials or full URLs with signatures.
    """


@dataclass(frozen=True)
class RenderStorageConfig:
    """One resolved render-storage configuration (secrets live only in memory)."""

    endpoint: str
    public_endpoint: str
    bucket: str
    prefix: str
    access_key: str
    secret_key: str
    link_ttl_seconds: int


@dataclass(frozen=True)
class PublishedRender:
    """One uploaded render: where it landed and the link that serves it."""

    bucket: str
    key: str
    link: str
    expires_at: str
    expires_in_seconds: int


def _env_text(env: Mapping[str, str], name: str) -> str:
    return (env.get(name) or "").strip()


def _normalise_prefix(raw: str) -> str:
    """A slash-terminated prefix; blank -> DEFAULT_PREFIX (never the root)."""
    prefix = raw.strip().strip("/")
    if not prefix:
        return DEFAULT_PREFIX
    return f"{prefix}/"


def _link_ttl_seconds(env: Mapping[str, str]) -> int:
    raw = _env_text(env, S3_LINK_TTL_ENV)
    if not raw:
        return DEFAULT_LINK_TTL_SECONDS
    try:
        value = int(raw)
    except ValueError:
        logger.warning("ignoring non-integer %s=%r; using default %s", S3_LINK_TTL_ENV, raw, DEFAULT_LINK_TTL_SECONDS)
        return DEFAULT_LINK_TTL_SECONDS
    if value <= 0:
        logger.warning("ignoring non-positive %s=%r; using default %s", S3_LINK_TTL_ENV, raw, DEFAULT_LINK_TTL_SECONDS)
        return DEFAULT_LINK_TTL_SECONDS
    if value < MIN_LINK_TTL_SECONDS:
        logger.warning("%s=%r below minimum; clamped to %s", S3_LINK_TTL_ENV, raw, MIN_LINK_TTL_SECONDS)
        return MIN_LINK_TTL_SECONDS
    if value > MAX_LINK_TTL_SECONDS:
        logger.warning("%s=%r above maximum; clamped to %s", S3_LINK_TTL_ENV, raw, MAX_LINK_TTL_SECONDS)
        return MAX_LINK_TTL_SECONDS
    return value


def _validate_endpoint(name: str, raw: str) -> str:
    value = raw.rstrip("/")
    if not value.startswith(("http://", "https://")):
        raise RenderStorageError(f"{name} must start with http:// or https:// (got {value!r})")
    return value


def config_from_env(environ: Mapping[str, str] | None = None) -> RenderStorageConfig | None:
    """Resolve S3 config from the environment.

    None -> render storage is not configured (no required var is set at all).
    RenderStorageError -> a partial/malformed configuration; the caller reports
    it rather than silently degrading to "off".
    """
    env = os.environ if environ is None else environ
    endpoint = _env_text(env, S3_ENDPOINT_ENV)
    bucket = _env_text(env, S3_BUCKET_ENV)
    access_key = _env_text(env, S3_ACCESS_KEY_ENV)
    secret_key = _env_text(env, S3_SECRET_KEY_ENV)
    if not (endpoint or bucket or access_key or secret_key):
        return None
    missing = [
        name
        for name, value in (
            (S3_ENDPOINT_ENV, endpoint),
            (S3_BUCKET_ENV, bucket),
            (S3_ACCESS_KEY_ENV, access_key),
            (S3_SECRET_KEY_ENV, secret_key),
        )
        if not value
    ]
    if missing:
        raise RenderStorageError("render storage is partially configured; missing: " + ", ".join(missing))
    resolved_endpoint = _validate_endpoint(S3_ENDPOINT_ENV, endpoint)
    public_raw = _env_text(env, S3_PUBLIC_ENDPOINT_ENV)
    public_endpoint = _validate_endpoint(S3_PUBLIC_ENDPOINT_ENV, public_raw) if public_raw else resolved_endpoint
    return RenderStorageConfig(
        endpoint=resolved_endpoint,
        public_endpoint=public_endpoint,
        bucket=bucket,
        prefix=_normalise_prefix(_env_text(env, S3_PREFIX_ENV)),
        access_key=access_key,
        secret_key=secret_key,
        link_ttl_seconds=_link_ttl_seconds(env),
    )


def _boto_config() -> Config:
    """The ONE botocore config: SigV4 + path-style, bounded timeouts/retries."""
    return Config(
        signature_version="s3v4",
        s3={"addressing_style": "path"},
        connect_timeout=5.0,
        read_timeout=30.0,
        retries={"max_attempts": 2, "mode": "standard"},
    )


def build_client(config: RenderStorageConfig, *, endpoint: str) -> Any:
    """A boto3 S3 client bound to ONE endpoint host.

    Presigned URLs are host-bound, so the upload client (in-cluster endpoint)
    and the signing client (public endpoint) are separate: a URL signed for the
    in-cluster host fails with SignatureDoesNotMatch on the public host and
    vice versa.  Kept a module-level function so tests can substitute a client.
    """
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=DEFAULT_REGION,
        aws_access_key_id=config.access_key,
        aws_secret_access_key=config.secret_key,
        config=_boto_config(),
    )


def _describe_s3_error(action: str, config: RenderStorageConfig, key: str, exc: Exception) -> str:
    """One actionable line for a failed S3 call; never includes credentials."""
    if isinstance(exc, ClientError):
        error = exc.response.get("Error") or {}
        code = str(error.get("Code") or "S3 error")
        detail = str(error.get("Message") or "").strip()
        reason = f"{code}: {detail}" if detail else code
    else:
        reason = str(exc) or exc.__class__.__name__
    return f"S3 {action} failed for {config.bucket}/{key}: {reason}"


def _utc_after(seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class S3RenderStorage:
    """Upload a render PNG, then mint a presigned GET link for it."""

    def __init__(self, config: RenderStorageConfig, client_factory: Callable[..., Any] | None = None) -> None:
        self.config = config
        self._client_factory = client_factory or build_client

    @property
    def link_ttl_seconds(self) -> int:
        return self.config.link_ttl_seconds

    def _key_for(self, filename: str) -> str:
        safe_name = Path(filename).name
        if not safe_name or safe_name == ".png":
            safe_name = "render.png"
        elif not safe_name.endswith(".png"):
            safe_name = f"{safe_name}.png"
        return f"{self.config.prefix}{safe_name}"

    def publish(self, png: bytes, filename: str) -> PublishedRender:
        """PUT the PNG to the bucket, then presign a GET link for the same key."""
        cfg = self.config
        key = self._key_for(filename)
        try:
            uploader = self._client_factory(cfg, endpoint=cfg.endpoint)
            uploader.put_object(
                Bucket=cfg.bucket,
                Key=key,
                Body=png,
                ContentType=CONTENT_TYPE_PNG,
            )
        except (BotoCoreError, ClientError) as exc:
            raise RenderStorageError(_describe_s3_error("upload", cfg, key, exc)) from exc
        except Exception as exc:
            raise RenderStorageError(f"S3 upload failed for {cfg.bucket}/{key}: {exc}") from exc
        try:
            signer = self._client_factory(cfg, endpoint=cfg.public_endpoint)
            link = signer.generate_presigned_url(
                "get_object",
                Params={"Bucket": cfg.bucket, "Key": key},
                ExpiresIn=cfg.link_ttl_seconds,
                HttpMethod="GET",
            )
        except (BotoCoreError, ClientError) as exc:
            raise RenderStorageError(_describe_s3_error("presign", cfg, key, exc)) from exc
        except Exception as exc:
            raise RenderStorageError(f"could not presign the render link for {cfg.bucket}/{key}: {exc}") from exc
        return PublishedRender(
            bucket=cfg.bucket,
            key=key,
            link=link,
            expires_at=_utc_after(cfg.link_ttl_seconds),
            expires_in_seconds=cfg.link_ttl_seconds,
        )


def from_env(environ: Mapping[str, str] | None = None) -> S3RenderStorage | None:
    """Build the storage from env, or None when render storage is not configured."""
    config = config_from_env(environ)
    return None if config is None else S3RenderStorage(config)
