"""Regression guard for the silent sidecar startup hang (PID 1 vs xvfb-run).

Debian bookworm's xvfb-run starts Xvfb and then waits for Xvfb's
SIGUSR1-to-parent readiness signal; Xvfb skips that signal when its parent is
PID 1 (getppid() != 1). An entrypoint that `exec`s xvfb-run makes it the
container's PID 1, so Xvfb comes up and listens but Blender is never launched
and no log line is emitted (Xvfb output goes to xvfb-run's /dev/null).

These are static checks on the shipped script (no Xvfb/Blender needed):
  - the entrypoint must NOT exec xvfb-run; it must run it as a child and wait
  - it must pass -e /dev/stderr so xauth/Xvfb diagnostics are not swallowed
  - the display/Blender command wiring stays intact
Plus `sh -n` for shell syntax when /bin/sh is available.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = REPO_ROOT / "blender" / "entrypoint.sh"
DOCKERFILE = REPO_ROOT / "blender" / "Dockerfile"


def _script() -> str:
    return ENTRYPOINT.read_text(encoding="utf-8")


def _code_lines() -> list[str]:
    """Non-comment, non-blank lines with line continuations joined."""
    joined = re.sub(r"\\\n", " ", _script())
    return [
        ln.strip()
        for ln in joined.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def test_entrypoint_exists_and_is_executable() -> None:
    assert ENTRYPOINT.is_file()
    assert ENTRYPOINT.stat().st_mode & 0o111, "entrypoint.sh must stay executable (chmod 0755)"


def test_entrypoint_does_not_exec_xvfb_run() -> None:
    # The whole bug: `exec xvfb-run` made xvfb-run PID 1 -> Xvfb skips SIGUSR1 -> silent hang.
    code = "\n".join(_code_lines())
    assert not re.search(r"(?m)^\s*exec\s+xvfb-run\b", code), (
        "entrypoint.sh must NOT exec xvfb-run: xvfb-run as PID 1 hangs forever because "
        "Xvfb does not signal PID 1 for readiness (see blender/README.md)"
    )


def test_xvfb_run_is_backgrounded_and_waited_on() -> None:
    code = "\n".join(_code_lines())
    assert re.search(r"(?m)^xvfb-run\b.*&\s*$", code), "xvfb-run must run as a background child of the entrypoint (PID 1)"
    assert re.search(r"(?m)^child=\$!\s*$", code), "the backgrounded xvfb-run pid must be captured in `child`"
    assert re.search(r"(?m)^wait\s+\"?\$child\"?\s*$", code), "the entrypoint (PID 1) must `wait` on the xvfb-run child"


def test_xvfb_run_error_output_goes_to_stderr_not_devnull() -> None:
    # `-e /dev/stderr` keeps xauth/Xvfb errors in the pod log; the default is /dev/null.
    xvfb_line = next((ln for ln in _code_lines() if ln.startswith("xvfb-run")), "")
    assert "-e /dev/stderr" in xvfb_line, f"xvfb-run must pass -e /dev/stderr (got: {xvfb_line!r})"
    assert not re.search(r"-e\s+/dev/null", xvfb_line)


def test_xvfb_run_keeps_display_args_and_blender_command() -> None:
    code = "\n".join(_code_lines())
    assert "-a" in code  # auto server number
    assert "-screen 0 1280x1024x24 -nolisten tcp" in code
    assert "blender --python /opt/blender/start_addon.py" in code


def test_dockerfile_entrypoint_unchanged() -> None:
    assert 'ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]' in DOCKERFILE.read_text(encoding="utf-8")


def test_shell_syntax_ok() -> None:
    sh = shutil.which("sh")
    if sh is None:
        return  # no POSIX shell on this host; static checks above still ran
    proc = subprocess.run([sh, "-n", str(ENTRYPOINT)], capture_output=True, text=True)
    assert proc.returncode == 0, f"sh -n failed: {proc.stderr}"
