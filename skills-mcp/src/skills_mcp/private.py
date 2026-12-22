"""Private skills — a person's own tier, on the PVC.

Layout:  SKILLS_PRIVATE_DIR (default /data/private) / <identity> / <skill> / SKILL.md

Same contract as the git tier (name == folder, YAML frontmatter, no backups),
because it goes through the SAME loader. The only difference is where it lives
and who may see it.

Names are unique WITHIN this tier (one folder per name). A private skill MAY
reuse a global skill's name: the two sit side by side, both are listed, and the
caller picks by description then fetches by id. Nothing is hidden.

Writes are versioned. Every change appends an immutable copy under the hidden
`.history/<skill>/` directory; the active SKILL.md remains the pointer to the
latest version. `create` and `update` are separate on purpose, and `update`
requires the version the caller read: a stale edit is refused, not merged.
The UI and the MCP tools both write through this module.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import catalog as catalog_mod
from .catalog import Skill

ENV_PRIVATE_DIR = "SKILLS_PRIVATE_DIR"
DEFAULT_PRIVATE_DIR = "/data/private"

#: Folder-safe, lowercase: what the loader requires (name == folder).
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
MAX_BODY = 64 * 1024

#: How many versions a skill keeps. The current one is never pruned.
MAX_VERSIONS = 20

#: One lock for every private write. The pod runs a single replica (the PVC is
#: ReadWriteOnce), so an in-process lock is enough to make the version check
#: and the swap one step. A second replica would need a cross-process lock.
_write_lock = threading.RLock()

_VERSION_RE = re.compile(r"v(\d+)")
_VERSION_FILE_RE = re.compile(r"^v(\d+)\.md$")


def private_dir() -> Path:
    return Path(os.getenv(ENV_PRIVATE_DIR, "").strip() or DEFAULT_PRIVATE_DIR)


def root_for(identity: str) -> Path:
    from .prefs import safe_identity

    return private_dir() / safe_identity(identity)


_cache: dict[str, tuple[float, tuple[Skill, ...], tuple[str, ...]]] = {}


def load(identity: str | None) -> tuple[tuple[Skill, ...], tuple[str, ...]]:
    """(skills, warnings) for one identity. Empty for anonymous callers."""
    if not identity:
        return (), ()
    directory = root_for(identity)
    try:
        stamp = max((p.stat().st_mtime for p in directory.glob("*/SKILL.md")), default=0.0)
    except OSError:
        return (), ()
    cached = _cache.get(identity)
    if cached is not None and cached[0] == stamp:
        return cached[1], cached[2]

    skills: dict[str, Skill] = {}
    warnings: list[str] = []
    try:
        children = sorted(directory.iterdir())
    except OSError:
        children = []
    for child in children:
        if not child.is_dir() or child.name.startswith("."):
            continue
        if not (child / catalog_mod.SKILL_FILE).is_file():
            continue
        try:
            skill = catalog_mod.load_skill(child, source_path="private")
        except catalog_mod.SkillError as exc:
            warnings.append(f"private/{identity}/{child.name}: {exc} (skipped)")
            continue
        if skill.name in skills:
            warnings.append(f"private/{identity}/{child.name}: duplicate {skill.name!r} (skipped)")
            continue
        skills[skill.name] = skill

    ordered = tuple(skills[name] for name in sorted(skills))
    _cache[identity] = (stamp, ordered, tuple(warnings))
    return ordered, tuple(warnings)


# ------------------------------------------------------------------ errors


class PrivateError(ValueError):
    """A rejected write. The message is shown to the user verbatim."""


class NameExists(PrivateError):
    """create() on a name this tier already has. Carries the current version
    so the caller can offer update instead of overwriting."""

    def __init__(self, name: str, existing: dict):
        super().__init__(f"a private skill named {name!r} already exists ({existing['version']})")
        self.name = name
        self.existing = existing


class VersionConflict(PrivateError):
    """update() with a version that is not the current one."""

    def __init__(self, expected: str, existing: dict):
        super().__init__(
            f"version conflict: expected {expected!r}, current is {existing['version']!r}"
        )
        self.expected = expected
        self.existing = existing


class SkillMissing(PrivateError):
    """update() on a private skill that does not exist."""

    def __init__(self, name: str):
        super().__init__(f"no private skill named {name!r}")
        self.name = name


# ------------------------------------------------------------------ versions


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _history_dir(identity: str, name: str) -> Path:
    return root_for(identity) / ".history" / name


def _read_index(identity: str, name: str) -> tuple[dict | None, bool]:
    """(index, rebuilt). The JSON is a cache of what the vN.md files say; when
    it is missing or corrupt, rebuild from those files so history is not lost."""
    directory = _history_dir(identity, name)
    try:
        doc = json.loads((directory / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        doc = None
    if (
        isinstance(doc, dict)
        and isinstance(doc.get("versions"), list)
        and isinstance(doc.get("current"), str)
    ):
        return doc, False

    versions: list[dict] = []
    for path in directory.glob("v*.md"):
        match = _VERSION_FILE_RE.match(path.name)
        if not match:
            continue
        try:
            data = path.read_bytes()
            stamp = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(
                timespec="seconds"
            )
        except OSError:
            continue
        versions.append(
            {
                "version": f"v{int(match.group(1))}",
                "sha256": _sha256(data),
                "bytes": len(data),
                "created_at": stamp,
            }
        )
    if not versions:
        return None, True
    versions.sort(key=lambda item: int(item["version"][1:]))
    return {"current": versions[-1]["version"], "versions": versions}, True


def _next_version(versions: list[dict]) -> str:
    highest = 0
    for item in versions:
        match = _VERSION_RE.fullmatch(str(item.get("version", "")))
        if match:
            highest = max(highest, int(match.group(1)))
    return f"v{highest + 1}"


def _info(name: str, index: dict) -> dict:
    current = next(
        (item for item in index["versions"] if item["version"] == index["current"]),
        {},
    )
    return {"name": name, "version": index["current"], "sha256": current.get("sha256", "")}


def _prune(directory: Path, index: dict) -> None:
    versions = index["versions"]
    keep = versions[-MAX_VERSIONS:]
    current = index["current"]
    if current and current not in {item["version"] for item in keep}:
        older = [item for item in versions if item["version"] != current]
        keep = [item for item in versions if item["version"] == current]
        keep += older[-(MAX_VERSIONS - 1):] if MAX_VERSIONS > 1 else []
    keep.sort(key=lambda item: int(item["version"][1:]))
    kept = {item["version"] for item in keep}
    for item in versions:
        if item["version"] in kept:
            continue
        try:
            (directory / f"{item['version']}.md").unlink()
        except OSError:
            pass
    index["versions"] = keep


def _write_index(identity: str, name: str, index: dict) -> None:
    _atomic_write(
        _history_dir(identity, name) / "index.json",
        (json.dumps(index, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )


def _ensure_index(identity: str, name: str, active: bytes) -> dict:
    """The index for the active content, adopting or recording it when needed.

    No index yet (a skill from before versions existed) -> the active file is
    v1. Active content that differs from the recorded current version (an edit
    outside this module, or a crashed write) becomes a NEW version — history is
    never silently rewritten.
    """
    directory = _history_dir(identity, name)
    index, rebuilt = _read_index(identity, name)
    if index is None:
        index = {"current": "", "versions": []}
    changed = rebuilt
    current = next(
        (item for item in index["versions"] if item["version"] == index["current"]), None
    )
    current_bytes = None
    if current is not None:
        try:
            current_bytes = (directory / f"{current['version']}.md").read_bytes()
        except OSError:
            current_bytes = None
    if current is None or current_bytes != active:
        version = _next_version(index["versions"])
        _atomic_write(directory / f"{version}.md", active)
        index["versions"].append(
            {
                "version": version,
                "sha256": _sha256(active),
                "bytes": len(active),
                "created_at": _now_iso(),
            }
        )
        index["current"] = version
        changed = True
    if changed:
        _prune(directory, index)
        _write_index(identity, name, index)
    return index


def _current_locked(identity: str, name: str) -> tuple[dict, bytes] | None:
    try:
        active = skill_path(identity, name).read_bytes()
    except OSError:
        return None
    return _ensure_index(identity, name, active), active


def _append_version(identity: str, name: str, index: dict, payload: bytes) -> dict:
    directory = _history_dir(identity, name)
    version = _next_version(index["versions"])
    # Version copy first, then the active pointer, then the index. A crash
    # between any two is repaired by _ensure_index on the next read.
    _atomic_write(directory / f"{version}.md", payload)
    _atomic_write(skill_path(identity, name), payload)
    index["versions"].append(
        {
            "version": version,
            "sha256": _sha256(payload),
            "bytes": len(payload),
            "created_at": _now_iso(),
        }
    )
    index["current"] = version
    _prune(directory, index)
    _write_index(identity, name, index)
    invalidate(identity)
    return _info(name, index)


# ------------------------------------------------------------------ reading


def read(identity: str, name: str) -> dict | None:
    """The editor's view of one private skill: name, description, body,
    version and content hash. None when it does not exist."""
    if not isinstance(name, str) or not NAME_RE.match(name):
        return None
    with _write_lock:
        current = _current_locked(identity, name)
    if current is None:
        return None
    index, active = current
    try:
        front, body = _split(active.decode("utf-8"))
    except UnicodeDecodeError:
        return None
    info = _info(name, index)
    return {
        "name": name,
        "description": front.get("description", ""),
        "body": body,
        "version": info["version"],
        "sha256": info["sha256"],
    }


def _split(text: str) -> tuple[dict[str, str], str]:
    """(frontmatter, body) — a tiny reader so the editor round-trips cleanly."""
    if not text.startswith("---"):
        return {}, text
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}, text
    front: dict[str, str] = {}
    for line in parts[1].splitlines():
        key, _, value = line.partition(":")
        if key.strip() and value.strip():
            front[key.strip()] = value.strip().strip('"').strip("'")
    return front, parts[2].lstrip("\n")


# ------------------------------------------------------------------ writing


def skill_path(identity: str, name: str) -> Path:
    return root_for(identity) / name / catalog_mod.SKILL_FILE


def invalidate(identity: str) -> None:
    """Drop the cached view so the next read sees the write."""
    _cache.pop(identity, None)


def validate(name: str, description: str, body: str, forbidden: set[str]) -> tuple[str, str, str]:
    """Normalise + check. Raises PrivateError with a user-facing message."""
    name = (name or "").strip().lower()
    description = " ".join((description or "").split())
    body = (body or "").strip()
    if not NAME_RE.match(name):
        raise PrivateError("name must be lowercase letters, digits and dashes (max 63), e.g. my-runbook")
    if name in forbidden:
        raise PrivateError(f"the name {name!r} is already taken in this tier — pick another")
    if not description:
        raise PrivateError("description is required (one line: when should an agent use this?)")
    if len(description) > 400:
        raise PrivateError(f"description is {len(description)} chars; keep it under 400")
    if not body:
        raise PrivateError("body is required")
    if len(body.encode()) > MAX_BODY:
        raise PrivateError(f"body is larger than {MAX_BODY // 1024} KB")
    return name, description, body


def _render(name: str, description: str, body: str) -> bytes:
    # Quote both scalars: an unquoted `description: 12` becomes a YAML int and
    # would be read back as "no description".
    return (
        f"---\nname: {json.dumps(name)}\ndescription: {json.dumps(description)}\n---\n\n{body}\n"
    ).encode("utf-8")


def create(
    identity: str, name: str, description: str, body: str, *, forbidden: set[str] | None = None
) -> dict:
    """Create a NEW private skill at v1. Raises NameExists when this tier
    already has the name — create never changes an existing skill."""
    name, description, body = validate(name, description, body, forbidden or set())
    payload = _render(name, description, body)
    with _write_lock:
        current = _current_locked(identity, name)
        if current is not None:
            index, _active = current
            raise NameExists(name, _info(name, index))
        directory = _history_dir(identity, name)
        if directory.exists():
            shutil.rmtree(directory)  # leftover history from a deleted skill: a new skill starts at v1
        info = _append_version(identity, name, {"current": "", "versions": []}, payload)
        return {**info, "changed": True}


def update(
    identity: str,
    name: str,
    description: str,
    body: str,
    *,
    expected_version: str,
    forbidden: set[str] | None = None,
) -> dict:
    """Change an existing private skill, appending a new immutable version.
    Raises SkillMissing when absent and VersionConflict when `expected_version`
    is not the current one. Identical content is a no-op."""
    name, description, body = validate(name, description, body, forbidden or set())
    payload = _render(name, description, body)
    with _write_lock:
        current = _current_locked(identity, name)
        if current is None:
            raise SkillMissing(name)
        index, active = current
        if expected_version != index["current"]:
            raise VersionConflict(str(expected_version), _info(name, index))
        if active == payload:
            return {**_info(name, index), "changed": False}
        info = _append_version(identity, name, index, payload)
        return {**info, "changed": True}


def save(
    identity: str, name: str, description: str, body: str, *, forbidden: set[str] | None = None
) -> str:
    """Upsert helper for callers that do not hold a version (tests, scripts).
    The UI and MCP tools use create/update so a stale edit is refused."""
    try:
        info = create(identity, name, description, body, forbidden=forbidden)
    except NameExists as exc:
        info = update(
            identity,
            name,
            description,
            body,
            expected_version=exc.existing["version"],
            forbidden=forbidden,
        )
    return info["name"]


def delete(identity: str, name: str) -> bool:
    """Remove a private skill and its version history (the UI's explicit delete)."""
    if not isinstance(name, str) or not NAME_RE.match(name):
        return False
    with _write_lock:
        directory = root_for(identity) / name
        path = directory / catalog_mod.SKILL_FILE
        try:
            path.unlink()
        except OSError:
            return False
        try:
            directory.rmdir()
        except OSError:
            pass
        shutil.rmtree(_history_dir(identity, name), ignore_errors=True)
        invalidate(identity)
        return True
