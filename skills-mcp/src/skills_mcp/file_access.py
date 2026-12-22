"""Read files inside a skill directory — one place for the safety rules.

The MCP tool (get_skill_file), the browser viewer, and (later) the download
endpoint must all apply the same checks: a relative path only, no traversal or
symlink escape, no backups/bytecode, and a size cap. A second copy of these
rules would drift; keep them here.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from . import catalog as catalog_mod

#: Hard ceiling for a file returned INTO context. The download path will have
#: its own cap because bytes written to disk never enter the context window.
MAX_INLINE_BYTES = 256 * 1024


class FileAccessError(ValueError):
    """A refused read. The message is shown to the user verbatim."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code  # "path" | "escape" | "directory" | "missing" | "ignored" | "too_large"


def safe_relative_path(raw: str) -> PurePosixPath:
    """Validate a caller-supplied path. Raises FileAccessError with a readable reason."""
    if not isinstance(raw, str) or not raw.strip():
        raise FileAccessError(
            "path must be a non-empty path relative to the skill directory", "path"
        )
    normalized = raw.strip().replace("\\\\", "/")
    if normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":"):
        raise FileAccessError(
            "path must be relative to the skill directory (absolute paths are refused)", "path"
        )
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        raise FileAccessError("path must name a file inside the skill directory", "path")
    if any(part == ".." for part in parts):
        raise FileAccessError("path must not contain '..' (directory traversal is refused)", "path")
    return PurePosixPath(*parts)


def resolve_skill_file(skill, relative: PurePosixPath) -> Path:
    """Resolve a validated relative path inside the skill, refusing escapes and
    non-files. Raises FileAccessError."""
    base = Path(skill.directory).resolve()
    target = (Path(skill.directory) / Path(*relative.parts)).resolve()

    # Symlink and traversal escape guard: the resolved file must live under the
    # skill directory, whatever the requested path looked like.
    if target != base and base not in target.parents:
        raise FileAccessError("refused: path escapes the skill directory", "escape")
    if target.is_dir():
        raise FileAccessError("path is a directory, not a file", "directory")
    if not target.is_file():
        raise FileAccessError("file not found in this skill", "missing")
    if catalog_mod.is_ignored_file(target.name) or any(
        part in catalog_mod.IGNORED_DIRS for part in relative.parts
    ):
        raise FileAccessError("refused: backup/bytecode files are never served", "ignored")
    return target


def read_skill_file(skill, raw: str, *, max_bytes: int = MAX_INLINE_BYTES) -> tuple[PurePosixPath, bytes]:
    """Validate, resolve, size-check and read one file. Returns (relative path, bytes)."""
    relative = safe_relative_path(raw)
    target = resolve_skill_file(skill, relative)
    size = target.stat().st_size
    if size > max_bytes:
        raise FileAccessError(
            f"file is {size} bytes, over the {max_bytes}-byte cap", "too_large"
        )
    return relative, target.read_bytes()
