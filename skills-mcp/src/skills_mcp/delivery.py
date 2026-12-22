"""Signed, short-lived download links and provenance for skill files.

get_skill hands out a URL per file (plus one for a provenance manifest). A URL
is a bearer token scoped to one item, signed with HMAC-SHA256. It expires
quickly, names one file or the manifest, and the endpoint re-checks that the
skill is still visible to the token's identity and that the bytes still match
the hash the caller was promised. Long-lived API keys never leave the server.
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
#: Where a skill's downloaded files belong, relative to the project root.
LOCAL_SKILLS_DIR = ".skills"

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


def _file_entries(skill) -> list[dict]:
    """The bytes we will hand out, with their local destinations. Team only
    for now: the private tier has no file-writing path yet."""
    if skill.source_path == "private":
        return []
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
        entries.append(
            {
                "path": path,
                "bytes": size,
                "sha256": hashlib.sha256(data).hexdigest(),
                "local_path": f"{LOCAL_SKILLS_DIR}/{skill.name}/{path}",
            }
        )
    return entries


def _document(skill, source: dict, fetched_at: int, files: list[dict]) -> bytes:
    doc = {
        "tool": "skills-mcp",
        "skill": skill.name,
        "tier": "team",
        "local_root": f"{LOCAL_SKILLS_DIR}/{skill.name}",
        "fetched_at": _iso(fetched_at),
        "source": source,
        "files": files,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def provenance_bytes(skill, source: dict, fetched_at: int) -> bytes:
    """The .source.json document for the skill's CURRENT downloadable files."""
    return _document(skill, source, fetched_at, _file_entries(skill))


def build(
    skill, identity: str | None, source: dict, *, now: float | None = None
) -> tuple[list[dict], dict | None]:
    """(downloads, provenance) for one get_skill response.

    Each download carries its manifest facts, its local destination under
    .skills/<skill>/, and a short-lived signed URL. provenance is a separate
    signed download for .skills/<skill>/.source.json, or None when the skill
    has no deliverable files.
    """
    if not skill.files or skill.source_path == "private":
        return [], None
    current = int(now if now is not None else time.time())
    expires = current + DOWNLOAD_TTL_S
    base = public_url()
    files = _file_entries(skill)
    if not files:
        return [], None

    manifest = _document(skill, source, current, files)
    manifest_sha = hashlib.sha256(manifest).hexdigest()
    sub = identity or ""

    def token(claims: dict) -> str:
        return make_token(
            {**claims, "tier": "team", "skill": skill.name, "sub": sub}, expires_at=expires
        )

    downloads: list[dict] = []
    for item in files:
        url = f"{base}/files/{token({'kind': 'file', 'path': item['path'], 'sha256': item['sha256']})}"
        downloads.append({**item, "source": source, "url": url, "expires_at": _iso(expires)})

    provenance = {
        "local_path": f"{LOCAL_SKILLS_DIR}/{skill.name}/.source.json",
        "bytes": len(manifest),
        "sha256": manifest_sha,
        "source": source,
        "url": f"{base}/files/{token({'kind': 'provenance', 'sha256': manifest_sha, 'fetched_at': current})}",
        "expires_at": _iso(expires),
    }
    return downloads, provenance
