"""Packaging regression tests for BlenderMCP — the deploy-blocker class.

Root cause being pinned: the server image is built with a NON-editable
'uv pip install --system --no-deps .' and runs the installed 'blender-mcp'
console script (= blender_mcp.server:main) from site-packages.  Any module
or package that server.py imports but that the wheel does not ship makes
the container crash-loop at startup with ModuleNotFoundError.  mcp_auth (the
fleet auth module) and the vendored mcp_fleet_common package (health,
metrics, audit) both hit exactly this in other fleet repos.

Three layers must agree, and each has a test:

1. pyproject.toml declares the src-layout blender_mcp PACKAGE (via
   package-dir + packages), the vendored mcp_fleet_common package, and the
   root-level mcp_auth py-module (plus an AST cross-check of the package's
   imports so the list cannot silently drift again).
2. The Dockerfile COPYs the build context those declarations need — src/,
   mcp_auth.py and the vendored mcp_fleet_common/ dir — and does not exclude
   them via .dockerignore; its build-time import gate imports the installed
   modules from /tmp.
3. (skipif no local build backend) a wheel built from the tree with
   'pip wheel --no-deps --no-build-isolation' actually CONTAINS them all.

Hermetic and offline: no network (build isolation off, --no-deps), no import of
server.py, and the wheel build runs on a tmp COPY of the build inputs so the
source tree stays clean (no build/ residue in git status).

Known environment split (fleet unit-test convention): the SQLhandler venv has
no setuptools, so the wheel-content proof SKIPs there; layer 1 + 2 still run.

Run: python -m pytest tests/test_packaging.py -q
"""

from __future__ import annotations

import ast
import importlib.util
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest
import yaml

APP_DIR = Path(__file__).resolve().parent.parent
PYPROJECT = APP_DIR / "pyproject.toml"
DOCKERFILE = APP_DIR / "Dockerfile"
DOCKERIGNORE = APP_DIR / ".dockerignore"

PACKAGE = "blender_mcp"
REQUIRED_PACKAGE_MODULES = ["__init__", "server", "blender_client", "code_guard", "render_storage"]
# mcp_auth is the fleet top-level py-module at the REPO ROOT: it stays a
# py-module (imported as "import mcp_auth", never relative) and must ship at the
# wheel root, not inside the package.
REQUIRED_TOP_LEVEL_MODULES = ["mcp_auth"]
# The vendored fleet package installs as its own top-level package from the
# repo root (audit/health/metrics/namespace_policy).
REQUIRED_PACKAGES = ["mcp_fleet_common"]
REQUIRED_FLEET_MODULES = ["__init__", "audit", "health", "metrics", "namespace_policy"]

# Build-context files/dirs the Dockerfile must COPY (pyproject + the src
# package tree + the root-level py-module + the vendored package dir).
REQUIRED_COPY_ENTRIES = ["pyproject.toml", "src", "mcp_auth.py", "mcp_fleet_common"]

# Build-required entries .dockerignore must never exclude.
BANNED_IGNORE_PATTERNS = {
    "src",
    "src/",
    "src/blender_mcp",
    "src/blender_mcp/",
    "mcp_auth.py",
    "mcp_fleet_common",
    "mcp_fleet_common/",
    "blender_mcp",
    "*.py",
}


def _pyproject() -> dict:
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


def _setuptools_config() -> dict:
    return _pyproject().get("tool", {}).get("setuptools", {})


def _copy_sources() -> set[str]:
    """All source paths named on COPY lines in the Dockerfile (trailing
    slashes normalized so directory COPYs compare cleanly)."""
    sources: set[str] = set()
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("COPY ") and not stripped.startswith("COPY --"):
            parts = stripped.split()
            # COPY <src...> <dest> — last token is the destination.
            sources.update(p.rstrip("/") for p in parts[1:-1])
    return sources


def _local_top_level_imports(py_file: Path) -> set[str]:
    """Top-level module names imported by a source file (AST, no import)."""
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    # Keep only names that resolve to a local file/package in the app dir.
    return {n for n in names if (APP_DIR / f"{n}.py").is_file() or (APP_DIR / n / "__init__.py").is_file()}


def _build_backend_available() -> bool:
    """The wheel-content test needs setuptools (the declared backend) + pip."""
    return importlib.util.find_spec("setuptools") is not None and importlib.util.find_spec("pip") is not None


# ---------------------------------------------------------------- layer 1


def test_pyproject_declares_all_required_modules() -> None:
    config = _setuptools_config()
    declared_packages = set(config.get("packages", []))
    declared_modules = set(config.get("py-modules", []))
    missing_pkgs = [p for p in [PACKAGE] if p not in declared_packages]
    assert not missing_pkgs, (
        f"pyproject [tool.setuptools] packages is missing {missing_pkgs}; the "
        "non-editable image install would crash-loop at startup "
        "(ModuleNotFoundError) because server.py imports them"
    )
    missing_mods = [m for m in REQUIRED_TOP_LEVEL_MODULES if m not in declared_modules]
    assert not missing_mods, (
        f"pyproject [tool.setuptools] py-modules is missing {missing_mods}; the "
        "non-editable image install would crash-loop at startup "
        "(ModuleNotFoundError) because server.py imports them"
    )
    # setuptools ships a declared package as a WHOLE, so every runtime module
    # must also be present in the package tree — a file missing from src/ is
    # silently absent from the wheel exactly like an undeclared py-module.
    pkg_dir = APP_DIR / "src" / PACKAGE
    missing_files = [m for m in REQUIRED_PACKAGE_MODULES if not (pkg_dir / f"{m}.py").is_file()]
    assert not missing_files, (
        f"src/{PACKAGE}/ is missing {missing_files}; the package ships as a "
        "tree, so a module that is not there never reaches the wheel"
    )
    assert config.get("package-dir", {}).get(PACKAGE) == f"src/{PACKAGE}", (
        "package-dir must map the blender_mcp package to src/blender_mcp"
    )


def test_pyproject_declares_vendored_packages() -> None:
    declared = set(_setuptools_config().get("packages", []))
    missing = [p for p in REQUIRED_PACKAGES if p not in declared]
    assert not missing, (
        f"pyproject [tool.setuptools] packages is missing {missing}; the "
        "vendored package must install with the wheel (G1 pilot convention)"
    )
    for module in REQUIRED_FLEET_MODULES:
        assert (APP_DIR / "mcp_fleet_common" / f"{module}.py").is_file(), (
            f"mcp_fleet_common/{module}.py is missing from the vendored package"
        )


def test_pyproject_modules_cover_all_local_imports() -> None:
    """AST drift-guard: every local top-level import of the package modules
    must be declared.  A new local import without a py-modules/packages update
    = the next image build crash-loops.  (Sibling modules inside the package
    are imported RELATIVELY and are covered by the tree check + the relative
    import test below.)"""
    declared = set(_setuptools_config().get("py-modules", [])) | set(_setuptools_config().get("packages", []))
    imported: set[str] = set()
    for src in REQUIRED_PACKAGE_MODULES:
        path = APP_DIR / "src" / PACKAGE / f"{src}.py"
        if path.is_file():
            imported |= _local_top_level_imports(path)
    undeclared = imported - declared
    assert not undeclared, (
        f"server.py/client/guard import local modules {sorted(undeclared)} that "
        f"pyproject does not declare (declared: {sorted(declared)})"
    )


def test_relative_imports_resolve_within_the_package() -> None:
    """Relative imports inside the wheel must point at shipped package files."""
    pkg_dir = APP_DIR / "src" / PACKAGE
    for module in REQUIRED_PACKAGE_MODULES:
        path = pkg_dir / f"{module}.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.level:
                continue
            if node.module:
                target = pkg_dir / f"{node.module}.py"
                assert target.is_file() or (pkg_dir / node.module / "__init__.py").is_file(), (
                    f"{module}.py imports .{node.module}, which is not shipped in src/{PACKAGE}/"
                )
            else:
                for alias in node.names:
                    if alias.name == "__version__":
                        assert (pkg_dir / "__init__.py").is_file()
                        continue
                    assert (pkg_dir / f"{alias.name}.py").is_file() or (
                        pkg_dir / alias.name / "__init__.py"
                    ).is_file(), f"{module}.py imports .{alias.name}, which is not shipped in src/{PACKAGE}/"


def test_console_script_entry_point_pins_server_main() -> None:
    """The image CMD runs the installed console script = server:main — the
    whole crash class exists because THAT import must resolve from
    site-packages.  Pin the mapping so it cannot be renamed silently."""
    scripts = _pyproject().get("project", {}).get("scripts", {})
    assert scripts.get("blender-mcp") == "blender_mcp.server:main"


def test_pyproject_metadata_matches_the_contract() -> None:
    project = _pyproject().get("project", {})
    assert project.get("name") == "blender-mcp"
    # Version is release-tooling owned: it must equal the chart version
    # (bump_version.sh moves Chart.yaml + pyproject + __init__ together), not a
    # hardcoded release number in the tests.
    chart = yaml.safe_load((APP_DIR / "helm" / "Chart.yaml").read_text(encoding="utf-8"))
    assert project.get("version") == chart["version"]
    deps = set(project.get("dependencies", []))
    assert {"mcp>=2.0.0", "starlette>=0.40.0", "uvicorn>=0.27.0", "boto3>=1.34.0"} <= deps, deps
    dev = set(_pyproject().get("dependency-groups", {}).get("dev", []))
    assert any(dep.startswith("pytest") for dep in dev), dev
    assert any(dep.startswith("pytest-asyncio") for dep in dev), dev
    pytest_opts = _pyproject().get("tool", {}).get("pytest", {}).get("ini_options", {})
    assert pytest_opts.get("pythonpath") == ["src", "."]
    import blender_mcp

    assert blender_mcp.__version__ == project["version"]


# ---------------------------------------------------------------- layer 2


def test_dockerfile_copies_all_build_context_files() -> None:
    sources = _copy_sources()
    missing = [e for e in REQUIRED_COPY_ENTRIES if e not in sources]
    assert not missing, (
        f"Dockerfile COPY lines do not bring {missing} into the build "
        "context; 'uv pip install --system --no-deps .' builds the wheel from "
        "/app, so anything not COPY'd cannot land in the wheel"
    )


def test_dockerfile_copies_fleet_common_directory() -> None:
    """The vendored dir must be COPY'd as a DIRECTORY, not just assumed present."""
    assert any(src.startswith("mcp_fleet_common") for src in _copy_sources()), (
        "Dockerfile must COPY mcp_fleet_common/ into the build context"
    )


def test_dockerfile_build_gate_imports_installed_modules_from_tmp() -> None:
    """The build-time import gate must run from /tmp (so /app cannot satisfy
    the import) and import every shipped local module + direct dependency."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    gate_lines = [
        line for line in text.splitlines() if line.strip().startswith("RUN cd /tmp") and "python -c" in line
    ]
    assert gate_lines, "Dockerfile must contain a build-time import gate run from /tmp"
    gate = gate_lines[0]
    for needle in (
        "from blender_mcp import server",
        "blender_client",
        "code_guard",
        "render_storage",
        "import boto3",
        "import mcp_auth",
        "mcp_fleet_common",
        "starlette",
        "uvicorn",
        "version('blender-mcp')",
    ):
        assert needle in gate, f"build import gate does not check {needle!r}: {gate}"
    assert "uv pip install --system --no-deps ." in text
    assert "USER 10001" in text
    assert "EXPOSE 9104" in text


def test_dockerfile_cmd_matches_contract() -> None:
    lines = [line.strip() for line in DOCKERFILE.read_text(encoding="utf-8").splitlines() if line.strip()]
    cmd = next((line for line in lines if line.startswith("CMD ")), "")
    assert cmd, "Dockerfile must set CMD"
    for needle in ('"blender-mcp"', '"--transport"', '"streamable-http"', '"sse"', '"--host"', '"0.0.0.0"', '"--port"', '"9104"'):
        assert needle in cmd, f"CMD missing {needle}: {cmd}"
    # no shell-form CMD (exec form is required so signals reach the server)
    assert cmd.startswith("CMD [")


def test_no_dockerignore_excludes_required_entries() -> None:
    """BlenderMCP ships a .dockerignore (excludes tests/helm/docs/blender);
    it must not exclude the auth module, the src package or the vendored dir
    (the logsearch/applygate/searxng pattern of ignoring only envs/caches/tests)."""
    assert DOCKERIGNORE.is_file(), ".dockerignore is missing"
    patterns = {
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    hit = patterns & BANNED_IGNORE_PATTERNS
    assert not hit, f".dockerignore excludes build-required entries: {sorted(hit)}"
    assert "tests/" in patterns or "tests" in patterns


# ---------------------------------------------------------------- layer 3


@pytest.mark.skipif(
    not _build_backend_available(),
    reason="no local build backend (setuptools/pip) in this interpreter — "
    "wheel-content proof exercised under a build-capable python instead",
)
def test_wheel_contains_all_required_modules(tmp_path: Path) -> None:
    """Deterministic offline proof: build the wheel from a tmp COPY of EXACTLY
    the build context the Dockerfile COPY lines assemble and assert every
    required module/package is inside.  Derived from the Dockerfile (not a
    hand-maintained list) so the two layers cannot disagree — a declared
    py-module missing from the build context is SILENTLY OMITTED by setuptools,
    which is precisely how this crash class ships unnoticed."""
    src = tmp_path / "build-src"
    src.mkdir()
    for entry in sorted(_copy_sources()):
        if any(c in entry for c in "*$"):
            continue  # defensive: no globs/build-args in these Dockerfiles
        source = APP_DIR / entry
        assert source.exists(), f"Dockerfile COPY source {entry} does not exist"
        if source.is_dir():
            shutil.copytree(source, src / entry, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(source, src / entry)
    out = tmp_path / "wheel"
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", str(src), "-w", str(out)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"pip wheel failed:\n{proc.stdout}\n{proc.stderr}"
    wheels = list(out.glob("*.whl"))
    assert len(wheels) == 1, f"expected exactly one wheel, got {wheels}"
    names = set(zipfile.ZipFile(wheels[0]).namelist())
    for module in REQUIRED_PACKAGE_MODULES:
        assert f"{PACKAGE}/{module}.py" in names, (
            f"wheel {wheels[0].name} does not contain {PACKAGE}/{module}.py — "
            "the image would crash-loop at startup (ModuleNotFoundError)"
        )
    for module in REQUIRED_TOP_LEVEL_MODULES:
        assert f"{module}.py" in names, (
            f"wheel {wheels[0].name} does not contain the top-level {module}.py — "
            "the image would crash-loop at startup (ModuleNotFoundError)"
        )
    for package in REQUIRED_PACKAGES:
        pkg_files = [n for n in names if n.startswith(f"{package}/") and n.endswith(".py")]
        assert f"{package}/__init__.py" in names, f"wheel does not contain the {package}/ package"
        assert len(pkg_files) >= len(REQUIRED_FLEET_MODULES), (
            f"wheel ships only {pkg_files} of {package}/ — expected the full vendored package"
        )
