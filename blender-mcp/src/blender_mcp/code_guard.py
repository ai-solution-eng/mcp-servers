"""Safe-mode AST guard for ``execute_blender_code`` — a prompt-injection guard,
**not a sandbox**.

What this is
------------
``validate_code`` statically inspects a script before it is sent to the Blender
add-on and rejects dangerous constructs with ``CodeRejected("line N: ...")``.
It exists so that untrusted text a model reads (scene object names, materials,
imported asset metadata, anything Blender returned) cannot smuggle a script
that touches the host filesystem, spawns processes, reaches the network, or
persists itself into Blender's startup handlers / scripts / add-ons.

What this is NOT
----------------
It is **not a sandbox** and must never be described as one.  CPython's static
analysis cannot bound what arbitrary Python does: allowed ``bpy`` operators
still read and write files (render output, save/open `.blend`, import/export,
image loading) and the guard does not enumerate every operator's side effects;
obfuscated control flow can defeat the alias tracking below; there is no CPU,
memory or time limit.  The real security boundary is the pod (loopback-only
add-on, non-root, read-only rootfs, no service-account token) plus the
opt-in gate: ``execute_blender_code`` is disabled unless the operator sets
``BLENDER_MCP_ALLOW_CODE_EXEC=true``.  Safe mode is the second, default-ON
layer that keeps *prompt-injected* scripts within ordinary Blender modelling
operations.  Disabling it (``BLENDER_MCP_SAFE_MODE=false``) is an explicit
operator decision to accept raw Python in the Blender sidecar.

Policy (conservative allowlist, independently implemented)
------------------------------------------------------------
* Only scripts that parse as Python are considered; syntax errors are rejected.
* ``import``/``from ... import`` are limited to ``ALLOWED_IMPORT_ROOTS``
  (bpy, bmesh, mathutils and pure-Python helpers); relative imports and
  ``import *`` are rejected.
* Dangerous builtins (``eval``, ``exec``, ``compile``, ``open``, ``__import__``,
  ``getattr``/``setattr``/``delattr``, ``globals``/``locals``/``vars``, ...) are
  rejected by name.
* Any name/attribute that both starts and ends with ``__`` (dunder access) is
  rejected.
* Blocked module names (os, sys, subprocess, socket, pathlib, ...) are rejected
  wherever they appear as a name.
* Dangerous Blender paths are rejected: ``bpy.app.handlers``, ``bpy.app.timers``,
  ``bpy.app.driver_namespace``, class/property registration, ``bpy.utils`` script
  loaders, ``bpy.data.texts``/``scripts``/``libraries``, ``wm.append``/``link``/
  ``lib_*``/``read_factory_settings``/``save_homefile``/``url_open``/``path_open``/
  ``quit_blender``, ``driver_add``/``drivers``, ``use_scripts`` (including the
  ``use_scripts=`` keyword on ``open_mainfile``), and the ``bpy.ops.script`` /
  ``text`` / ``preferences`` / ``extensions`` / ``console`` operator categories.
* Ordinary modelling is allowed: ``bpy``/``bmesh``/``mathutils`` geometry, materials,
  transforms, animation, rendering, saving/opening `.blend` files, import/export
  operators, ``bpy.data.images.load``, ``bpy.path`` helpers.

This module is deliberately dependency-free (stdlib only) so it can be unit
tested and audited on its own.
"""

from __future__ import annotations

import ast

__all__ = [
    "ALLOWED_IMPORT_ROOTS",
    "BANNED_BUILTINS",
    "BLOCKED_MODULE_NAMES",
    "CodeRejected",
    "validate_code",
]

#: Import roots a safe-mode script may use.  Everything else (os, sys,
#: subprocess, socket, pathlib, numpy, ...) is rejected.  Note that ``bpy``
#: submodules are still constrained below: ``import bpy.app.handlers`` is
#: rejected because the imported path itself is dangerous.
ALLOWED_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "array",
        "bisect",
        "bmesh",
        "bpy",
        "cmath",
        "collections",
        "colorsys",
        "copy",
        "dataclasses",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "heapq",
        "itertools",
        "json",
        "math",
        "mathutils",
        "random",
        "re",
        "statistics",
        "string",
        "textwrap",
        "typing",
        "unicodedata",
        "uuid",
    }
)

#: Builtins that must never be called/read from a safe-mode script.  Aliasing
#: is impossible for most of these because the name itself is checked at every
#: use site; ``getattr``/``setattr`` also defeat static attribute analysis.
BANNED_BUILTINS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "open",
        "__import__",
        "input",
        "breakpoint",
        "globals",
        "locals",
        "vars",
        "getattr",
        "setattr",
        "delattr",
        "memoryview",
        "help",
        "dir",
    }
)

#: Module names rejected wherever they appear as a bare name — even if the
#: script never imported them (they could be injected globals, and an alias
#: tracked from an allowed import is not something we want to reason about).
#: The first block is the fleet contract list; the rest are stdlib/network/
#: process/reflection modules that would be equally out of bounds.
BLOCKED_MODULE_NAMES: frozenset[str] = frozenset(
    {
        # contract list
        "os",
        "sys",
        "subprocess",
        "socket",
        "shutil",
        "pathlib",
        "glob",
        "tempfile",
        "io",
        "ctypes",
        "importlib",
        "pickle",
        "marshal",
        "inspect",
        "threading",
        "multiprocessing",
        "http",
        "urllib",
        "httpx",
        "requests",
        # adjacent stdlib / interpreter internals
        "asyncio",
        "builtins",
        "code",
        "codeop",
        "concurrent",
        "fcntl",
        "ftplib",
        "gc",
        "mmap",
        "nt",
        "platform",
        "posix",
        "pty",
        "pwd",
        "resource",
        "runpy",
        "select",
        "selectors",
        "signal",
        "site",
        "smtplib",
        "ssl",
        "stat",
        "sysconfig",
        "telnetlib",
        "types",
        "warnings",
        "webbrowser",
        "xmlrpc",
        "zipimport",
        "blender_mcp",
        "mcp_auth",
        "mcp_fleet_common",
    }
)

#: Attribute leaf names rejected on ANY object.  These are the Blender
#: persistence/auto-run hooks (handlers, timers, drivers, script registration,
#: script directories, script auto-execution flags) plus the ``wm`` operators
#: that execute scripts, open URLs/paths, quit, or load another file's scripts.
#: They are not names ordinary modelling code uses as attributes.
_BLOCKED_ATTR_LEAVES: frozenset[str] = frozenset(
    {
        "driver_add",
        "drivers",
        "register_class",
        "unregister_class",
        "execfile",
        "load_scripts",
        "script_directories",
        "use_scripts",
        "use_scripts_auto_execute",
        "handlers",
        "timers",
        "driver_namespace",
        "read_factory_settings",
        "save_homefile",
        "url_open",
        "path_open",
        "quit_blender",
    }
)

#: ``bpy.ops.<category>.*`` categories that are never allowed in safe mode:
#: script execution, text-block editing/execution, preferences (script
#: auto-exec, add-on paths), extension installs, and the Python console.
_BLOCKED_OP_CATEGORIES: frozenset[str] = frozenset({"script", "text", "preferences", "extensions", "console"})

#: ``bpy.ops.wm.<op>`` operators that are blocked (append/link pull datablocks —
#: including scripts — out of another .blend; ``lib_*`` are matched by prefix).
_BLOCKED_WM_OPS: frozenset[str] = frozenset(
    {
        "append",
        "link",
        "read_factory_settings",
        "save_homefile",
        "url_open",
        "path_open",
        "quit_blender",
    }
)

#: ``bpy.app.<attr>`` persistence hooks (handlers/timers run on future events;
#: driver_namespace is shared state reachable from driver expressions).
_BLOCKED_APP_ATTRS: frozenset[str] = frozenset({"handlers", "timers", "driver_namespace"})

#: ``bpy.utils.<fn>`` script-loading / class-registration helpers.
_BLOCKED_UTILS_ATTRS: frozenset[str] = frozenset(
    {"register_class", "unregister_class", "execfile", "load_scripts", "script_directories"}
)

#: ``bpy.data.<collection>`` collections that hold or load executable/script data.
_BLOCKED_DATA_ATTRS: frozenset[str] = frozenset({"texts", "scripts", "libraries"})

#: Keyword arguments that arm script execution on file open (Blender refuses
#: ``open_mainfile`` with these in safe mode; ever).  Checking keywords catches
#: both ``use_scripts=True`` and ``use_scripts=False``.
_BLOCKED_KEYWORDS: frozenset[str] = frozenset({"use_scripts", "use_scripts_auto_execute"})


class CodeRejected(ValueError):
    """Raised by :func:`validate_code` for a script safe mode will not allow.

    ``str(exc)`` always starts with ``"line N: "`` so the MCP tool can return
    ``"Rejected by safe mode - line N: ..."`` without exposing the script text.
    """


def _is_dunder(name: str) -> bool:
    return len(name) >= 4 and name.startswith("__") and name.endswith("__")


def _resolved_chain(node: ast.Attribute, aliases: dict[str, tuple[str, ...]]) -> tuple[str, ...] | None:
    """Return the dotted attribute chain for *node* when its root is a Name.

    ``bpy.app.handlers`` -> ("bpy", "app", "handlers"); ``a.handlers`` where
    ``a = bpy.app`` -> ("bpy", "app", "handlers").  Returns None when the
    attribute is rooted in an expression (call/subscript/...) that the static
    alias tracker cannot resolve — the leaf-name and dunder checks still apply
    to those, and the root expression's own sub-nodes are checked separately.
    """
    parts: list[str] = [node.attr]
    cur: ast.expr = node.value
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        prefix = aliases.get(cur.id, (cur.id,))
        return tuple(prefix) + tuple(reversed(parts))
    return None


def _check_chain(chain: tuple[str, ...]) -> str | None:
    """Reason string when a resolved dotted chain touches a blocked path."""
    # bpy.app.<hook>
    if len(chain) >= 3 and chain[:2] == ("bpy", "app") and chain[2] in _BLOCKED_APP_ATTRS:
        return f"access to dangerous Blender path {'.'.join(chain[:3])!r} is not allowed under safe mode"
    # bpy.utils.<script/class loader>
    if len(chain) >= 3 and chain[:2] == ("bpy", "utils") and chain[2] in _BLOCKED_UTILS_ATTRS:
        return f"access to dangerous Blender path {'.'.join(chain[:3])!r} is not allowed under safe mode"
    # bpy.data.<texts|scripts|libraries>
    if len(chain) >= 3 and chain[:2] == ("bpy", "data") and chain[2] in _BLOCKED_DATA_ATTRS:
        return f"access to dangerous Blender datablock collection {'.'.join(chain[:3])!r} is not allowed under safe mode"
    # bpy.ops.<category>.*
    if len(chain) >= 3 and chain[:2] == ("bpy", "ops") and chain[2] in _BLOCKED_OP_CATEGORIES:
        return f"access to Blender operator category 'bpy.ops.{chain[2]}' is not allowed under safe mode"
    # bpy.ops.wm.<append|link|lib_*|read_factory_settings|save_homefile|url_open|path_open|quit_blender>
    if len(chain) >= 4 and chain[:3] == ("bpy", "ops", "wm"):
        op = chain[3]
        if op in _BLOCKED_WM_OPS or op.startswith("lib_"):
            return f"access to dangerous Blender operator 'bpy.ops.wm.{op}' is not allowed under safe mode"
    # Any blocked leaf on any object (obj.driver_add, prefs.filepaths.use_scripts_auto_execute, ...)
    for part in chain[1:]:
        if part in _BLOCKED_ATTR_LEAVES:
            return f"access to banned attribute {part!r} is not allowed under safe mode"
    return None


def _name_reason(name: str) -> str | None:
    """Reason string when a bare Name is banned."""
    if name in BANNED_BUILTINS:
        return f"use of banned builtin {name!r} is not allowed under safe mode"
    if name in BLOCKED_MODULE_NAMES:
        return f"use of blocked module name {name!r} is not allowed under safe mode"
    if _is_dunder(name):
        return f"access to dunder name {name!r} is not allowed under safe mode"
    if name in _BLOCKED_ATTR_LEAVES:
        return f"use of banned name {name!r} is not allowed under safe mode"
    return None


def _check_import(node: ast.Import | ast.ImportFrom) -> tuple[list[tuple[int, int, str]], dict[str, tuple[str, ...]]]:
    """Validate one import statement; return (violations, new alias map)."""
    out: list[tuple[int, int, str]] = []
    new_aliases: dict[str, tuple[str, ...]] = {}
    lineno = getattr(node, "lineno", 1) or 1
    col = getattr(node, "col_offset", 0) or 0

    if isinstance(node, ast.Import):
        for alias in node.names:
            parts = tuple(alias.name.split("."))
            root = parts[0]
            reason = None
            if root in BLOCKED_MODULE_NAMES:
                reason = f"import of blocked module {alias.name!r} is not allowed under safe mode"
            elif root not in ALLOWED_IMPORT_ROOTS:
                reason = f"import of module {alias.name!r} is not allowed under safe mode"
            elif root == "bpy":
                reason = _check_chain(parts)
            if reason:
                out.append((lineno, col, reason))
                continue
            bound = alias.asname or root
            new_aliases[bound] = parts if alias.asname else (root,)
        return out, new_aliases

    # ImportFrom
    level = getattr(node, "level", 0) or 0
    if level:
        out.append((lineno, col, "relative imports are not allowed under safe mode"))
        return out, new_aliases
    module = node.module or ""
    if not module:
        out.append((lineno, col, "import from an empty module is not allowed under safe mode"))
        return out, new_aliases
    parts = tuple(module.split("."))
    root = parts[0]
    if root in BLOCKED_MODULE_NAMES:
        out.append((lineno, col, f"import of blocked module {module!r} is not allowed under safe mode"))
        return out, new_aliases
    if root not in ALLOWED_IMPORT_ROOTS:
        out.append((lineno, col, f"import of module {module!r} is not allowed under safe mode"))
        return out, new_aliases
    if root == "bpy":
        reason = _check_chain(parts)
        if reason:
            out.append((lineno, col, reason))
            return out, new_aliases
    for alias in node.names:
        if alias.name == "*":
            out.append((lineno, col, "wildcard imports are not allowed under safe mode"))
            continue
        chain = parts + (alias.name,)
        reason = None
        if root == "bpy":
            reason = _check_chain(chain)
        if reason is None and alias.name in BANNED_BUILTINS:
            reason = f"import of banned builtin {alias.name!r} is not allowed under safe mode"
        if reason is None and alias.name in BLOCKED_MODULE_NAMES:
            reason = f"import of blocked module name {alias.name!r} is not allowed under safe mode"
        if reason is None and _is_dunder(alias.name):
            reason = f"import of dunder name {alias.name!r} is not allowed under safe mode"
        if reason is None and alias.name in _BLOCKED_ATTR_LEAVES:
            reason = f"import of banned attribute {alias.name!r} is not allowed under safe mode"
        if reason:
            out.append((lineno, col, reason))
            continue
        bound = alias.asname or alias.name
        new_aliases[bound] = chain
    return out, new_aliases


def _validate_tree(code: str) -> None:
    try:
        tree = ast.parse(code, filename="<blender_mcp_script>", mode="exec")
    except SyntaxError as exc:
        lineno = exc.lineno or 1
        raise CodeRejected(f"line {lineno}: syntax error: {exc.msg or 'invalid syntax'}") from None

    violations: list[tuple[int, int, int, str]] = []
    aliases: dict[str, tuple[str, ...]] = {}
    counter = 0

    def add(node: ast.AST, reason: str) -> None:
        nonlocal counter
        counter += 1
        lineno = getattr(node, "lineno", 1) or 1
        col = getattr(node, "col_offset", 0) or 0
        violations.append((lineno, col, counter, reason))

    def record_targets(target: ast.AST, chain: tuple[str, ...] | None) -> None:
        if chain is None:
            return
        if isinstance(target, ast.Name):
            aliases[target.id] = chain
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                record_targets(elt, chain)

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            new_violations, new_aliases = _check_import(node)
            for lineno, col, reason in new_violations:
                counter += 1
                violations.append((lineno, col, counter, reason))
            aliases.update(new_aliases)
        elif isinstance(node, ast.Name):
            reason = _name_reason(node.id)
            if reason:
                add(node, reason)
        elif isinstance(node, ast.Attribute):
            if _is_dunder(node.attr):
                add(node, f"access to dunder attribute {node.attr!r} is not allowed under safe mode")
                continue
            chain = _resolved_chain(node, aliases)
            if chain is not None:
                reason = _check_chain(chain)
                if reason:
                    add(node, reason)
            elif node.attr in _BLOCKED_ATTR_LEAVES:
                add(node, f"access to banned attribute {node.attr!r} is not allowed under safe mode")
        elif isinstance(node, ast.keyword):
            if node.arg in _BLOCKED_KEYWORDS:
                add(node, f"keyword argument {node.arg!r} is not allowed under safe mode")
        elif isinstance(node, ast.ExceptHandler):
            if node.name and _is_dunder(node.name):
                add(node, f"access to dunder name {node.name!r} is not allowed under safe mode")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Function/class names are strings, not Name nodes; flag the ones
            # that would later be callable by a banned name.
            if _is_dunder(node.name):
                add(node, f"definition of dunder name {node.name!r} is not allowed under safe mode")
            elif node.name in BANNED_BUILTINS or node.name in _BLOCKED_ATTR_LEAVES:
                add(node, f"definition of banned name {node.name!r} is not allowed under safe mode")
        elif isinstance(node, ast.ClassDef):
            if _is_dunder(node.name):
                add(node, f"definition of dunder name {node.name!r} is not allowed under safe mode")
        elif isinstance(node, ast.Assign):
            chain = None
            if isinstance(node.value, ast.Attribute):
                chain = _resolved_chain(node.value, aliases)
                if chain is None:
                    # Keep the attribute's tail so later attribute checks still
                    # see the full path (e.g. x = a().b; x.register_class).
                    tail: list[str] = [node.value.attr]
                    cur: ast.expr = node.value.value
                    while isinstance(cur, ast.Attribute):
                        tail.append(cur.attr)
                        cur = cur.value
                    if not isinstance(cur, ast.Name):
                        chain = tuple(reversed(tail))
            elif isinstance(node.value, ast.Name):
                chain = aliases.get(node.value.id, (node.value.id,))
            for target in node.targets:
                record_targets(target, chain)
        elif isinstance(node, ast.AnnAssign):
            chain = None
            if isinstance(node.value, ast.Attribute):
                chain = _resolved_chain(node.value, aliases)
                if chain is None:
                    tail = [node.value.attr]
                    cur = node.value.value
                    while isinstance(cur, ast.Attribute):
                        tail.append(cur.attr)
                        cur = cur.value
                    if not isinstance(cur, ast.Name):
                        chain = tuple(reversed(tail))
            elif isinstance(node.value, ast.Name):
                chain = aliases.get(node.value.id, (node.value.id,))
            record_targets(node.target, chain)

    if violations:
        violations.sort(key=lambda item: (item[0], item[1], item[2]))
        lineno, _, _, reason = violations[0]
        raise CodeRejected(f"line {lineno}: {reason}")


def validate_code(code: str) -> None:
    """Validate *code* for safe mode; raise :class:`CodeRejected` on a violation.

    Returns ``None`` when the script is acceptable.  The exception message is
    ``"line N: <reason>"`` and never contains the script text.
    """
    if not isinstance(code, str):
        raise CodeRejected("line 1: code must be a string")
    if not code.strip():
        return
    _validate_tree(code)
