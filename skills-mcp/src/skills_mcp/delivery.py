"""Signed, short-lived download links for skill files.

get_skill hands out a URL per file; the agent curls it onto the user's machine.
A URL is a bearer token scoped to one file, signed with HMAC-SHA256. It expires
quickly, names one file, and the endpoint re-checks that the skill is still
visible to the token's identity and that the bytes still match the hash the
caller was promised. Long-lived API keys never leave the server.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import PurePosixPath

from . import file_access

ENV_PUBLIC_URL = "SKILLS_PUBLIC_URL"
ENV_SIGNING_SECRET = "SKILLS_DOWNLOAD_SECRET"
DOWNLOAD_TTL_S = 300
#: Bytes written to disk never enter the model's context, so this cap is larger
#: than get_skill_file's inline cap (256 KiB). Still small: a skill ships
#: scripts and templates, not a data dump.
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024

_EPHEMERAL_SECRET = secrets.token_bytes(32)


class TokenError(ValueError):
    """A download token that is malformed, tampered with, or expired."""


def _secret() -> bytes:
    value = os.getenv(ENV_SIGNING_SECRET, "").strip()
    return value.encode("utf-8") if value else _EPHEMERAL_SECRET


def public_url() -> str:
    """Where the agent should send its curl. The explicit override wins; then
    the chart's public host; else localhost (local dev only)."""
    explicit = os.getenv(ENV_PUBLIC_URL, "").strip()
    if explicit:
        return explicit.rstrip("/")
    host = os.getenv("MCP_HOSTNAME", "").strip()
    if host:
        if host.startswith(("http://", "https://")):
            return host.rstrip("/")
        return f"https://{host}"
    return "http://127.0.0.1:9101"


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def make_token(payload: dict, *, expires_at: int) -> str:
    body = _b64encode(
        json.dumps({**payload, "exp": int(expires_at)}, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
    )
    signature = hmac.new(_secret(), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64encode(signature)}"


def verify_token(token: str, *, now: float | None = None) -> dict:
    """Decode and verify one token. Raises TokenError for anything untrusted."""
    try:
        body, encoded_signature = token.split(".", 1)
        expected = hmac.new(_secret(), body.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64decode(encoded_signature)):
            raise TokenError("download link is not valid")
        data = json.loads(_b64decode(body))
        if not isinstance(data, dict):
            raise TokenError("download link is not valid")
        expires = int(data.get("exp", 0))
    except TokenError:
        raise
    except (ValueError, TypeError, json.JSONDecodeError, UnicodeError):
        raise TokenError("download link is not valid") from None
    current = time.time() if now is None else now
    if expires <= int(current):
        raise TokenError("download link expired")
    return data


def file_downloads(skill, identity: str | None, *, now: float | None = None) -> list[dict]:
    """Manifest entries for one skill's files.

    Team skills only for now: the private tier has no file-writing path yet, so
    there is nothing to hand out there (and no version history to pin to).
    """
    if not skill.files or skill.source_path == "private":
        return []
    current = int(now if now is not None else time.time())
    expires = current + DOWNLOAD_TTL_S
    base = public_url()
    entries: list[dict] = []
    for path in skill.files:
        try:
            target = file_access.resolve_skill_file(skill, PurePosixPath(path))
            size = target.stat().st_size
            if size > MAX_DOWNLOAD_BYTES:
                continue
            data = target.read_bytes()
        except (file_access.FileAccessError, OSError):
            continue
        sha = hashlib.sha256(data).hexdigest()
        token = make_token(
            {
                "tier": "team",
                "skill": skill.name,
                "path": path,
                "sha256": sha,
                "sub": identity or "",
            },
            expires_at=expires,
        )
        entries.append(
            {
                "path": path,
                "bytes": size,
                "sha256": sha,
                "url": f"{base}/files/{token}",
                "expires_at": _iso(expires),
            }
        )
    return entries
