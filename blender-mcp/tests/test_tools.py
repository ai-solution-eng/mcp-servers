"""End-to-end tool tests for BlenderMCP (offline, fake add-on, no Blender).

Every tool is exercised against FakeAddon over a real loopback TCP socket;
env vars point BLENDER_HOST/BLENDER_PORT/BLENDER_MCP_DATA_DIR at the fake and
a tmp data root.  Covers: the exact 9-tool surface + annotations, gate
refusals (code exec OFF by default; safe mode default ON), name/path
confinement, result shapes, audit trail (hash chain verified, caller-free for
local calls, raw code never logged), env parsing, and file layout.

Run: python -m pytest tests/test_tools.py -q
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
from types import SimpleNamespace

import pytest
from mcp.server.mcpserver import Image
from test_blender_client import PNG_MAGIC, FakeAddon, free_port, make_png

from blender_mcp import server
from mcp_fleet_common.audit import key_fingerprint, verify_audit_chain

EXPECTED_TOOLS = [
    "get_addon_status",
    "get_scene_info",
    "get_object_info",
    "look",
    "list_scenes",
    "save_scene",
    "open_scene",
    "reset_scene",
    "execute_blender_code",
]
AUDIT_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
VIEWPORT_FILE_RE = re.compile(r"viewport-\d{8}T\d{6}Z-[0-9a-f]{8}\.png")
CAMERA_FILE_RE = re.compile(r"camera-\d{8}T\d{6}Z-[0-9a-f]{8}\.png")

BASE_ENV = {
    "BLENDER_MCP_TIMEOUT_SECONDS": "2",
    "BLENDER_MCP_ALLOW_CODE_EXEC": "false",
    "BLENDER_MCP_SAFE_MODE": "true",
    "BLENDER_MCP_MAX_CODE_BYTES": "65536",
    "BLENDER_MCP_AUDIT_ENABLED": "true",
}

# ---------------------------------------------------------------------------
# Fixtures + helpers
# ---------------------------------------------------------------------------


@pytest.fixture()
def env(monkeypatch, tmp_path):
    addon = FakeAddon().start()
    data = tmp_path / "data"
    monkeypatch.setenv("BLENDER_HOST", addon.host)
    monkeypatch.setenv("BLENDER_PORT", str(addon.port))
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(data))
    for key, value in BASE_ENV.items():
        monkeypatch.setenv(key, value)
    for key in (
        "BLENDER_MCP_AUDIT_FILE",
        "BLENDER_MCP_METRICS_ENABLED",
        "BLENDER_MCP_LOG_LEVEL",
        # render storage is opt-in; tests that want links set these explicitly
        "BLENDER_MCP_S3_ENDPOINT",
        "BLENDER_MCP_S3_PUBLIC_ENDPOINT",
        "BLENDER_MCP_S3_BUCKET",
        "BLENDER_MCP_S3_PREFIX",
        "BLENDER_MCP_S3_ACCESS_KEY",
        "BLENDER_MCP_S3_SECRET_KEY",
        "BLENDER_MCP_S3_LINK_TTL_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)
    server._close_client()
    try:
        yield SimpleNamespace(addon=addon, data=data, tmp=tmp_path)
    finally:
        server._close_client()
        addon.stop()


def call_tool(name: str, arguments: dict | None = None):
    """Drive one tool through the REAL MCP dispatch (in-memory transport)."""
    from mcp.client._memory import InMemoryTransport
    from mcp.client.session import ClientSession

    async def run():
        async with InMemoryTransport(server.mcp) as streams, ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            return await session.call_tool(name, arguments or {})

    return asyncio.run(run())


def call_text(name: str, arguments: dict | None = None) -> str:
    result = call_tool(name, arguments)
    texts = [content.text for content in result.content if content.type == "text"]
    assert texts, f"tool {name} returned no text content: {result!r}"
    return "\n".join(texts)


def call_json(name: str, arguments: dict | None = None) -> dict:
    text = call_text(name, arguments)
    assert not text.startswith(("Error", "Rejected by safe mode")), text
    return json.loads(text)


def audit_path(env) -> object:
    return env.data / ".audit.jsonl"


def audit_entries(env) -> list[dict]:
    path = audit_path(env)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def audit_raw(env) -> str:
    path = audit_path(env)
    return path.read_text(encoding="utf-8") if path.exists() else ""


def assert_chain(env) -> None:
    report = verify_audit_chain(str(audit_path(env)))
    assert report["ok"] is True, report
    assert report["exists"] is True
    assert report["entries"] == len(audit_entries(env))
    assert report["first_bad_line"] is None


def assert_no_raw(env, *fragments: str) -> None:
    raw = audit_raw(env)
    for fragment in fragments:
        assert fragment not in raw, f"raw fragment {fragment!r} leaked into the audit trail"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Tool surface
# ---------------------------------------------------------------------------


def test_tool_surface_is_exactly_nine(env) -> None:
    tools = asyncio.run(server.mcp.list_tools())
    names = [tool.name for tool in tools]
    assert len(names) == 9
    assert sorted(names) == sorted(EXPECTED_TOOLS)
    # The server reports the package version; the package/chart/pyproject
    # lockstep is asserted in test_packaging + test_chart (no hardcoded release).
    from blender_mcp import __version__ as package_version

    assert server.__version__ == package_version
    assert server.mcp.name == "blender-mcp"


def test_tool_annotations_and_titles(env) -> None:
    tools = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    read_only = ["get_addon_status", "get_scene_info", "get_object_info", "look", "list_scenes"]
    for name in read_only:
        ann = tools[name].annotations
        assert ann.read_only_hint is True, name
        assert ann.destructive_hint is False, name
        assert ann.open_world_hint is False, name
    # save writes a new file but does not destroy state; overwrite is gated.
    ann = tools["save_scene"].annotations
    assert (ann.read_only_hint, ann.destructive_hint, ann.open_world_hint) == (False, False, False)
    # open/reset replace scene state; execute runs arbitrary code.
    for name in ("open_scene", "reset_scene", "execute_blender_code"):
        ann = tools[name].annotations
        assert ann.read_only_hint is False, name
        assert ann.destructive_hint is True, name
        assert ann.open_world_hint is False, name
    for name, tool in tools.items():
        assert tool.title, f"{name} has no title"
        assert tool.description, f"{name} has no description"


def test_read_tool_docstrings_warn_about_untrusted_blender_text(env) -> None:
    tools = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    for name in ("get_addon_status", "get_scene_info", "get_object_info", "look", "execute_blender_code"):
        assert "untrusted" in tools[name].description.lower(), name


# ---------------------------------------------------------------------------
# get_addon_status
# ---------------------------------------------------------------------------


def test_get_addon_status_connected(env) -> None:
    data = call_json("get_addon_status")
    assert data["connected"] is True
    assert data["host"] == env.addon.host
    assert data["port"] == env.addon.port
    assert data["code_exec_enabled"] is False
    assert data["safe_mode"] is True
    assert data["s3_configured"] is False
    assert data["data_dir"] == str(env.data)
    assert data["blender_version"] == "4.5.3 LTS"
    assert data["addon_version"] == "2.6.6"
    assert data["addon_protocol"] == 21
    assert "error" not in data
    assert env.addon.command_types() == ["ping", "get_addon_info"]


def test_get_addon_status_reflects_gate_flags(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    monkeypatch.setenv("BLENDER_MCP_SAFE_MODE", "false")
    data = call_json("get_addon_status")
    assert data["connected"] is True
    assert data["code_exec_enabled"] is True
    assert data["safe_mode"] is False


def _set_s3_env(monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_S3_ENDPOINT", "http://seaweedfs-s3.example.svc.cluster.local:8333")
    monkeypatch.setenv("BLENDER_MCP_S3_PUBLIC_ENDPOINT", "https://seaweedfs-s3.example.test")
    monkeypatch.setenv("BLENDER_MCP_S3_BUCKET", "blender-renders")
    monkeypatch.setenv("BLENDER_MCP_S3_PREFIX", "renders/")
    monkeypatch.setenv("BLENDER_MCP_S3_ACCESS_KEY", "test-access")
    monkeypatch.setenv("BLENDER_MCP_S3_SECRET_KEY", "test-secret")
    monkeypatch.setenv("BLENDER_MCP_S3_LINK_TTL_SECONDS", "600")


def test_get_addon_status_reflects_s3_configured(env, monkeypatch) -> None:
    assert call_json("get_addon_status")["s3_configured"] is False
    _set_s3_env(monkeypatch)
    assert call_json("get_addon_status")["s3_configured"] is True


def test_get_addon_status_partial_s3_config_reads_not_configured(env, monkeypatch) -> None:
    # A partial config is a misconfiguration (look() reports it), but status
    # must still answer and say links are unavailable rather than raising.
    monkeypatch.setenv("BLENDER_MCP_S3_ENDPOINT", "http://seaweedfs-s3.example.svc.cluster.local:8333")
    data = call_json("get_addon_status")
    assert data["connected"] is True
    assert data["s3_configured"] is False


def test_get_addon_status_unreachable_never_raises(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_PORT", str(free_port()))
    server._close_client()
    data = call_json("get_addon_status")
    assert data["connected"] is False
    assert data["port"] == int(os.environ["BLENDER_PORT"])
    assert "could not connect" in data["error"]
    assert "blender_version" not in data


def test_get_addon_status_ping_failed(env) -> None:
    env.addon.ping_pong = False
    data = call_json("get_addon_status")
    assert data["connected"] is False
    assert "ping failed" in data["error"]
    assert env.addon.command_types() == ["ping"]


def test_get_addon_status_ping_error_response(env) -> None:
    env.addon.fail_types["ping"] = "ping broke"
    data = call_json("get_addon_status")
    assert data["connected"] is False
    assert data["error"] == "ping broke"


def test_get_addon_status_ping_ok_but_info_error(env) -> None:
    env.addon.ping_ok_but_info_error = True
    data = call_json("get_addon_status")
    assert data["connected"] is True
    assert data["error"] == "handshake failed"
    assert "addon_version" not in data
    assert "blender_version" not in data


# ---------------------------------------------------------------------------
# get_scene_info
# ---------------------------------------------------------------------------


def test_get_scene_info_trusted_script(env) -> None:
    data = call_json("get_scene_info")
    assert data["name"] == "Scene"
    assert data["object_count"] == 3
    assert data["shown"] == 3
    assert [obj["name"] for obj in data["objects"]] == ["Cube", "Camera", "Light"]
    cube = data["objects"][0]
    assert set(cube) == {"name", "type", "location", "dimensions", "parent"}
    assert cube["type"] == "MESH"
    assert cube["dimensions"] == [2.0, 2.0, 2.0]
    assert data["objects"][2]["parent"] == "Cube"
    assert data["materials"] == ["Metal", "Wood"]
    assert data["collections"] == ["Collection"]
    assert data["active_camera"] == "Camera"
    assert data["render_engine"] == "CYCLES"
    assert data["resolution"] == [1920, 1080]
    assert (data["frame_start"], data["frame_end"], data["frame_current"]) == (1, 250, 1)
    assert data["file_path"] == "/data/scenes/demo.blend"
    # one trusted-script execute_code call, no native get_scene_info
    assert env.addon.command_types() == ["execute_code"]
    script = env.addon.commands_of("execute_code")[0]["params"]["code"]
    assert "LIMIT = 30" in script
    assert "__BLENDER_MCP_JSON__" in script


def test_get_scene_info_limit_is_clamped(env) -> None:
    low = call_json("get_scene_info", {"limit": 0})
    assert low["shown"] == 1
    assert len(low["objects"]) == 1
    assert "LIMIT = 1" in env.addon.commands_of("execute_code")[-1]["params"]["code"]
    high = call_json("get_scene_info", {"limit": 500})
    assert high["shown"] == 3  # the fake scene only has 3 objects
    assert "LIMIT = 100" in env.addon.commands_of("execute_code")[-1]["params"]["code"]
    two = call_json("get_scene_info", {"limit": 2})
    assert two["shown"] == 2
    assert [o["name"] for o in two["objects"]] == ["Cube", "Camera"]


def test_get_scene_info_falls_back_to_addon_native(env) -> None:
    env.addon.scene_script_fails = True
    data = call_json("get_scene_info")
    assert data["name"] == "Scene"
    assert data["object_count"] == 3
    assert data["shown"] == 3
    assert data["source"] == "addon_native"
    assert "10 objects" in data["note"]
    assert data["materials"] == []
    assert data["collections"] == []
    assert data["active_camera"] is None
    assert data["materials_count"] == 2
    assert set(data["objects"][0]) == {"name", "type", "location", "dimensions", "parent"}
    assert data["objects"][0]["dimensions"] is None
    assert env.addon.command_types() == ["execute_code", "get_scene_info"]


def test_get_scene_info_falls_back_when_marker_missing(env) -> None:
    env.addon.scene_script_no_marker = True
    data = call_json("get_scene_info")
    assert data["source"] == "addon_native"
    assert data["shown"] == 3
    assert env.addon.command_types() == ["execute_code", "get_scene_info"]


def test_get_scene_info_native_fallback_is_capped_at_ten(env) -> None:
    env.addon.scene_script_fails = True
    env.addon.scene["objects"] = [
        {"name": f"Obj{i}", "type": "MESH", "location": [0.0, 0.0, 0.0], "dimensions": [1.0, 1.0, 1.0], "parent": None}
        for i in range(12)
    ]
    env.addon.scene["object_count"] = 12
    data = call_json("get_scene_info")
    assert data["source"] == "addon_native"
    assert data["object_count"] == 12
    assert data["shown"] == 10
    assert len(data["objects"]) == 10


def test_get_scene_info_both_paths_fail(env) -> None:
    env.addon.scene_script_fails = True
    env.addon.fail_types["get_scene_info"] = "native broke"
    text = call_text("get_scene_info")
    assert text.startswith("Error: get_scene_info failed:")
    assert "native broke" in text
    assert "trusted script" in text


def test_get_scene_info_unreachable(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_PORT", str(free_port()))
    server._close_client()
    text = call_text("get_scene_info")
    assert text.startswith("Error: get_scene_info failed:")
    assert "could not connect" in text


# ---------------------------------------------------------------------------
# get_object_info
# ---------------------------------------------------------------------------


def test_get_object_info_existing(env) -> None:
    data = call_json("get_object_info", {"name": "Cube"})
    assert data["name"] == "Cube"
    assert data["type"] == "MESH"
    assert data["mesh"] == {"vertices": 8, "edges": 12, "polygons": 6}
    assert data["materials"] == ["Metal"]
    command = env.addon.commands_of("get_object_info")[0]
    assert command["params"] == {"name": "Cube"}


def test_get_object_info_missing_object(env) -> None:
    text = call_text("get_object_info", {"name": "Ghost"})
    assert text.startswith("Error:")
    assert "Object not found: Ghost" in text


def test_get_object_info_empty_name(env) -> None:
    text = asyncio.run(server.get_object_info("   "))
    assert text.startswith("Error: name is required")
    assert env.addon.commands == []


def test_get_object_info_unreachable(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_PORT", str(free_port()))
    server._close_client()
    text = call_text("get_object_info", {"name": "Cube"})
    assert text.startswith("Error:")
    assert "could not connect" in text


# ---------------------------------------------------------------------------
# look
# ---------------------------------------------------------------------------


def test_look_viewport_returns_image_and_caption(env) -> None:
    result = call_tool("look", {"mode": "viewport", "max_size": 320, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    image_content = result.content[0]
    assert image_content.mime_type == "image/png"
    import base64

    png = base64.b64decode(image_content.data)
    assert png.startswith(PNG_MAGIC)
    assert png == make_png(320, 180)
    caption = result.content[1].text
    assert caption.startswith("Viewport screenshot saved to ")
    match = VIEWPORT_FILE_RE.search(caption)
    assert match, caption
    saved = env.data / "renders" / match.group(0)
    assert saved.is_file()
    assert saved.read_bytes() == png
    assert str(saved) in caption
    assert "320x180" in caption
    assert f"{len(png)} bytes" in caption
    # temp screenshot removed, .tmp empty
    assert list((env.data / ".tmp").glob("*")) == []
    # addon got the expected params; temp path was under <data>/.tmp
    params = env.addon.commands_of("get_viewport_screenshot")[0]["params"]
    assert params["max_size"] == 320
    assert params["format"] == "png"
    assert params["filepath"].startswith(str(env.data / ".tmp") + os.sep)
    assert params["filepath"].endswith(".png")
    assert not list((env.data / ".tmp").glob("shot-*.png"))


def test_look_viewport_direct_call_returns_image_object(env) -> None:
    result = asyncio.run(server.look(mode="viewport", max_size=64, base64=True))
    assert isinstance(result, list)
    assert len(result) == 2
    assert isinstance(result[0], Image)
    assert isinstance(result[1], str)
    assert result[0].data.startswith(PNG_MAGIC)
    assert result[0]._mime_type == "image/png"


def test_look_viewport_clamps_max_size(env) -> None:
    low = call_tool("look", {"mode": "viewport", "max_size": 1, "base64": True})
    assert "200x112" in low.content[1].text
    assert env.addon.commands_of("get_viewport_screenshot")[-1]["params"]["max_size"] == 200
    high = call_tool("look", {"mode": "viewport", "max_size": 99999, "base64": True})
    assert "2000x1125" in high.content[1].text
    assert env.addon.commands_of("get_viewport_screenshot")[-1]["params"]["max_size"] == 2000


def test_look_viewport_error_suggests_camera(env) -> None:
    env.addon.viewport_error = "No 3D viewport found"
    text = call_text("look", {"mode": "viewport"})
    assert text.startswith("Error: viewport capture failed:")
    assert "No 3D viewport found" in text
    assert 'mode="camera"' in text
    assert not list((env.data / "renders").glob("viewport-*.png"))
    assert not list((env.data / ".tmp").glob("shot-*.png"))


def test_look_viewport_status_error_suggests_camera(env) -> None:
    env.addon.viewport_status_error = "viewport subsystem crashed"
    text = call_text("look", {"mode": "viewport"})
    assert text.startswith("Error: viewport capture failed:")
    assert "viewport subsystem crashed" in text
    assert 'mode="camera"' in text


def test_look_viewport_missing_file_is_an_error(env) -> None:
    env.addon.viewport_no_file = True
    text = call_text("look", {"mode": "viewport"})
    assert text.startswith("Error: viewport capture failed:")
    assert "did not write a screenshot file" in text
    assert 'mode="camera"' in text
    assert not list((env.data / "renders").glob("viewport-*.png"))


def test_look_viewport_non_png_file_is_rejected(env) -> None:
    env.addon.viewport_bad_png = True
    text = call_text("look", {"mode": "viewport"})
    assert text.startswith("Error: viewport capture failed:")
    assert "not a PNG image" in text
    assert 'mode="camera"' in text
    assert not list((env.data / "renders").glob("viewport-*.png"))
    assert not list((env.data / ".tmp").glob("shot-*.png"))


def test_look_camera_returns_image_and_caption(env) -> None:
    result = call_tool("look", {"mode": "camera", "max_size": 512, "samples": 8, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    image_content = result.content[0]
    assert image_content.mime_type == "image/png"
    import base64

    png = base64.b64decode(image_content.data)
    caption = result.content[1].text
    assert caption.startswith("Camera render saved to ")
    match = CAMERA_FILE_RE.search(caption)
    assert match, caption
    saved = env.data / "renders" / match.group(0)
    assert saved.is_file()
    assert saved.read_bytes() == png
    assert png.startswith(PNG_MAGIC)
    assert str(saved) in caption
    assert "512x288" in caption
    assert "8 samples" in caption
    assert "Cycles CPU" in caption
    assert "0.42s" in caption
    assert f"{len(png)} bytes" in caption
    script = env.addon.commands_of("execute_code")[-1]["params"]["code"]
    assert "SAMPLES = 8" in script
    assert "TARGET_LONGEST = 512" in script
    assert "OUTPUT_PATH = " in script
    assert 'render.engine = "CYCLES"' in script
    assert 'cycles.device = "CPU"' in script
    assert "bpy.ops.render.render(write_still=True)" in script
    assert "__BLENDER_MCP_RENDER__" in script


def test_look_camera_direct_call_returns_path_backed_image(env) -> None:
    result = asyncio.run(server.look(mode="camera", max_size=256, samples=4, base64=True))
    assert isinstance(result, list) and len(result) == 2
    assert isinstance(result[0], Image)
    assert isinstance(result[1], str)
    assert result[0].path is not None and result[0].path.is_file()
    assert result[0]._mime_type == "image/png"
    assert result[0].path.name.startswith("camera-")
    assert "4 samples" in result[1]


def test_look_camera_clamps_samples_and_size(env) -> None:
    low = asyncio.run(server.look(mode="camera", max_size=10, samples=0, base64=True))
    script = env.addon.commands_of("execute_code")[-1]["params"]["code"]
    assert "SAMPLES = 1" in script
    assert "TARGET_LONGEST = 200" in script
    assert "200x112" in low[1]
    high = asyncio.run(server.look(mode="camera", max_size=5000, samples=500, base64=True))
    script = env.addon.commands_of("execute_code")[-1]["params"]["code"]
    assert "SAMPLES = 128" in script
    assert "TARGET_LONGEST = 2000" in script
    assert "2000x1125" in high[1]
    assert "128 samples" in high[1]


def test_look_camera_script_failure_renders_traceback(env) -> None:
    env.addon.camera_script_fails = True
    text = call_text("look", {"mode": "camera"})
    assert text.startswith("Error: camera render failed: RuntimeError: Cycles render failed")
    assert "Traceback (most recent call last):" in text
    assert not list((env.data / "renders").glob("camera-*.png"))


def test_look_camera_missing_marker_is_an_error(env) -> None:
    env.addon.camera_no_marker = True
    text = call_text("look", {"mode": "camera"})
    assert text.startswith("Error: camera render failed:")
    assert "did not report a render result" in text
    assert not list((env.data / "renders").glob("camera-*.png"))


def test_look_unknown_mode(env) -> None:
    text = call_text("look", {"mode": "xray"})
    assert text.startswith("Error: unknown look mode 'xray'")
    assert "viewport" in text and "camera" in text
    assert env.addon.commands == []


def test_look_mode_is_case_insensitive(env) -> None:
    result = call_tool("look", {"mode": "Camera", "max_size": 320, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    assert "Camera render saved to " in result.content[1].text


# --- render links (S3) -----------------------------------------------------


class _FakeS3Client:
    """Records put_object/generate_presigned_url calls; no network."""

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
        return (
            f"https://seaweedfs-s3.example.test/{Params['Bucket']}/{Params['Key']}"
            f"?X-Amz-Expires={ExpiresIn}&X-Amz-Signature=fake"
        )


@pytest.fixture()
def s3_env(env, monkeypatch):
    """env + a complete render-storage config wired to a fake boto3 client."""
    _set_s3_env(monkeypatch)
    clients: dict[str, _FakeS3Client] = {}

    def fake_build(config, *, endpoint):
        return clients.setdefault(endpoint, _FakeS3Client())

    monkeypatch.setattr(server.render_storage, "build_client", fake_build)
    return SimpleNamespace(env=env, addon=env.addon, data=env.data, clients=clients)


def test_look_camera_default_returns_link_not_image(s3_env) -> None:
    result = call_tool("look", {"mode": "camera", "max_size": 512, "samples": 8})
    assert [content.type for content in result.content] == ["text"]
    caption = result.content[0].text
    assert caption.startswith("Camera render saved to ")
    assert "Render link (valid until " in caption
    match = CAMERA_FILE_RE.search(caption)
    assert match, caption
    saved = s3_env.data / "renders" / match.group(0)
    assert saved.is_file()
    key = f"renders/{match.group(0)}"
    assert f"https://seaweedfs-s3.example.test/blender-renders/{key}?X-Amz-Expires=600" in caption

    cluster = s3_env.clients["http://seaweedfs-s3.example.svc.cluster.local:8333"]
    public = s3_env.clients["https://seaweedfs-s3.example.test"]
    assert len(cluster.puts) == 1 and cluster.presigns == []
    assert public.puts == [] and len(public.presigns) == 1
    put = cluster.puts[0]
    assert put["Bucket"] == "blender-renders"
    assert put["Key"] == key
    assert put["Body"] == saved.read_bytes()
    assert put["ContentType"] == "image/png"
    presign = public.presigns[0]
    assert presign["operation"] == "get_object"
    assert presign["Params"] == {"Bucket": "blender-renders", "Key": key}
    assert presign["ExpiresIn"] == 600
    assert presign["HttpMethod"] == "GET"


def test_look_viewport_default_returns_link_not_image(s3_env) -> None:
    result = call_tool("look", {"mode": "viewport", "max_size": 200})
    assert [content.type for content in result.content] == ["text"]
    caption = result.content[0].text
    assert caption.startswith("Viewport screenshot saved to ")
    match = VIEWPORT_FILE_RE.search(caption)
    assert match, caption
    assert f"blender-renders/renders/{match.group(0)}?X-Amz-Expires=600" in caption
    cluster = s3_env.clients["http://seaweedfs-s3.example.svc.cluster.local:8333"]
    assert len(cluster.puts) == 1 and cluster.puts[0]["Body"] == make_png(200, 112)


def test_look_base64_true_returns_image_and_link(s3_env) -> None:
    result = call_tool("look", {"mode": "camera", "max_size": 256, "samples": 4, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    assert "Render link (valid until " in result.content[1].text
    assert "https://seaweedfs-s3.example.test/blender-renders/renders/camera-" in result.content[1].text


def test_look_default_without_storage_returns_caption_only(env) -> None:
    result = call_tool("look", {"mode": "camera", "max_size": 256, "samples": 4})
    assert [content.type for content in result.content] == ["text"]
    caption = result.content[0].text
    assert caption.startswith("Camera render saved to ")
    assert "render links are not configured" in caption
    assert "base64=true" in caption
    match = CAMERA_FILE_RE.search(caption)
    assert match and (env.data / "renders" / match.group(0)).is_file()


def test_look_base64_true_without_storage_has_no_link_note(env) -> None:
    result = call_tool("look", {"mode": "camera", "max_size": 256, "samples": 4, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    caption = result.content[1].text
    assert "Render link" not in caption
    assert "render links are not configured" not in caption


def test_look_upload_failure_keeps_render_and_explains(s3_env, monkeypatch) -> None:
    from botocore.exceptions import ClientError

    class _DeniedS3(_FakeS3Client):
        def put_object(self, **kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "PutObject")

    monkeypatch.setattr(server.render_storage, "build_client", lambda config, *, endpoint: _DeniedS3())
    result = call_tool("look", {"mode": "camera", "max_size": 256, "samples": 4})
    assert [content.type for content in result.content] == ["text"]
    caption = result.content[0].text
    assert caption.startswith("Camera render saved to ")
    assert "Render link unavailable: S3 upload failed for blender-renders/renders/camera-" in caption
    assert "AccessDenied: denied" in caption
    assert "base64=true" in caption
    match = CAMERA_FILE_RE.search(caption)
    assert match and (s3_env.data / "renders" / match.group(0)).is_file()


def test_look_upload_failure_with_base64_still_returns_image(s3_env, monkeypatch) -> None:
    class _BrokenS3(_FakeS3Client):
        def put_object(self, **kwargs):
            raise RuntimeError("connection refused")

    monkeypatch.setattr(server.render_storage, "build_client", lambda config, *, endpoint: _BrokenS3())
    result = call_tool("look", {"mode": "camera", "max_size": 256, "samples": 4, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    caption = result.content[1].text
    assert "Render link unavailable: S3 upload failed for blender-renders/renders/camera-" in caption
    assert "connection refused" in caption


def test_look_partial_s3_config_reports_misconfiguration(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_S3_ENDPOINT", "http://seaweedfs-s3.example.svc.cluster.local:8333")
    result = call_tool("look", {"mode": "camera", "max_size": 256, "samples": 4})
    assert [content.type for content in result.content] == ["text"]
    caption = result.content[0].text
    assert "Render link unavailable: render storage is partially configured; missing:" in caption
    assert "BLENDER_MCP_S3_BUCKET" in caption
    assert "base64=true" in caption


# ---------------------------------------------------------------------------
# list_scenes
# ---------------------------------------------------------------------------


def test_list_scenes_empty_creates_dir_and_never_calls_blender(env) -> None:
    data = call_json("list_scenes")
    assert data == {"count": 0, "scenes": []}
    assert (env.data / "scenes").is_dir()
    assert env.addon.commands == []


def test_list_scenes_lists_only_blend_files_sorted(env) -> None:
    scenes = env.data / "scenes"
    scenes.mkdir(parents=True)
    (scenes / "b.blend").write_bytes(b"bb")
    (scenes / "a.blend").write_bytes(b"aaa")
    (scenes / "UPPER.blend").write_bytes(b"u")
    (scenes / "notes.txt").write_text("not a scene")
    (scenes / "dir.blend").mkdir()
    (scenes / "other.scene").write_bytes(b"x")
    data = call_json("list_scenes")
    assert data["count"] == 3
    assert [scene["name"] for scene in data["scenes"]] == ["UPPER", "a", "b"]
    by_name = {scene["name"]: scene for scene in data["scenes"]}
    assert set(by_name["a"]) == {"name", "path", "size_bytes", "modified"}
    assert by_name["a"]["path"] == str(scenes / "a.blend")
    assert by_name["a"]["size_bytes"] == 3
    assert by_name["b"]["size_bytes"] == 2
    for scene in data["scenes"]:
        assert AUDIT_TS_RE.match(scene["modified"]), scene["modified"]
    assert env.addon.commands == []


def test_list_scenes_works_without_blender(env) -> None:
    scenes = env.data / "scenes"
    scenes.mkdir(parents=True)
    (scenes / "solo.blend").write_bytes(b"x")
    env.addon.stop()
    data = call_json("list_scenes")
    assert data["count"] == 1
    assert data["scenes"][0]["name"] == "solo"


# ---------------------------------------------------------------------------
# save_scene
# ---------------------------------------------------------------------------


def test_save_scene_success(env) -> None:
    data = call_json("save_scene", {"name": "demo1"})
    target = env.data / "scenes" / "demo1.blend"
    assert data["saved"] is True
    assert data["name"] == "demo1"
    assert data["path"] == str(target)
    assert data["bytes"] == target.stat().st_size
    assert data["bytes"] > 0
    assert target.read_bytes().startswith(b"BLENDER-v405-FAKE:demo1.blend")
    script = env.addon.commands_of("execute_code")[-1]["params"]["code"]
    assert f"bpy.ops.wm.save_as_mainfile(filepath={json.dumps(str(target))}, check_existing=False)" in script
    entries = audit_entries(env)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["event"] == "scene_save"
    assert entry["tool"] == "save_scene"
    assert entry["ok"] is True
    assert entry["name"] == "demo1"
    assert entry["path"] == str(target)
    assert entry["bytes"] == data["bytes"]
    assert entry["overwrite"] is False
    assert AUDIT_TS_RE.match(entry["ts"]), entry["ts"]
    assert "caller" not in entry
    assert_chain(env)
    assert_no_raw(env, "save_as_mainfile", "bpy.ops.wm", "import bpy")


def test_save_scene_refuses_existing_without_overwrite(env) -> None:
    call_json("save_scene", {"name": "demo"})
    commands_before = len(env.addon.commands)
    text = call_text("save_scene", {"name": "demo"})
    assert text.startswith("Error:")
    assert "already exists" in text
    assert "overwrite=true" in text
    assert len(env.addon.commands) == commands_before
    entries = audit_entries(env)
    assert entries[-1]["event"] == "scene_save"
    assert entries[-1]["ok"] is False
    assert entries[-1]["reason"] == "exists"
    assert entries[-1]["overwrite"] is False
    assert_chain(env)


def test_save_scene_overwrite(env) -> None:
    call_json("save_scene", {"name": "demo"})
    data = call_json("save_scene", {"name": "demo", "overwrite": True})
    assert data["saved"] is True
    entries = audit_entries(env)
    assert entries[-1]["ok"] is True
    assert entries[-1]["overwrite"] is True
    assert_chain(env)


@pytest.mark.parametrize(
    "bad_name",
    ["../evil", "a/b", "a\\b", ".hidden", "-dash", "", "x" * 65, "space name", "semi;colon", "evil.blend/..", "caf\u00e9"],
)
def test_save_scene_rejects_bad_names_and_stays_confined(env, bad_name: str) -> None:
    text = call_text("save_scene", {"name": bad_name})
    assert text.startswith("Error: invalid scene name:")
    assert env.addon.commands == []
    assert not (env.tmp / "evil.blend").exists()
    assert not (env.data / "evil.blend").exists()
    entries = audit_entries(env)
    assert len(entries) == 1
    assert entries[0]["event"] == "scene_save"
    assert entries[0]["ok"] is False
    assert entries[0]["reason"] == "invalid_name"
    assert_chain(env)


def test_save_scene_rejects_symlink_escape(env) -> None:
    outside = env.tmp / "outside.blend"
    outside.write_bytes(b"ORIGINAL")
    scenes = env.data / "scenes"
    scenes.mkdir(parents=True)
    os.symlink(outside, scenes / "link.blend")
    text = call_text("save_scene", {"name": "link", "overwrite": True})
    assert text.startswith("Error: invalid scene name:")
    assert "escapes the scenes directory" in text
    assert env.addon.commands == []
    assert outside.read_bytes() == b"ORIGINAL"
    assert audit_entries(env)[-1]["reason"] == "invalid_name"


def test_save_scene_addon_error(env) -> None:
    env.addon.save_error = "Disk full while saving"
    text = call_text("save_scene", {"name": "demo"})
    assert text.startswith("Error: save_scene failed:")
    assert "Disk full while saving" in text
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["reason"] == "addon_error"
    assert not (env.data / "scenes" / "demo.blend").exists()
    assert_chain(env)


def test_save_scene_file_not_written(env) -> None:
    env.addon.save_writes_file = False
    text = call_text("save_scene", {"name": "demo"})
    assert text.startswith("Error: save_scene failed:")
    assert "did not write" in text
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["reason"] == "file_not_written"
    assert_chain(env)


def test_save_scene_unwritable_data_dir(env, monkeypatch) -> None:
    blocker = env.tmp / "blocker"
    blocker.write_text("i am a file")
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(blocker / "data"))
    text = call_text("save_scene", {"name": "demo"})
    assert text.startswith("Error: save_scene failed:")
    assert "cannot create scenes directory" in text
    # audit itself is under the unwritable data root -> best-effort, never raises
    assert not (env.data / ".audit.jsonl").exists()


# ---------------------------------------------------------------------------
# open_scene
# ---------------------------------------------------------------------------


def test_open_scene_requires_confirm(env) -> None:
    text = call_text("open_scene", {"name": "demo"})
    assert text.startswith("Error: confirm=true is required to open a scene")
    assert "confirm=true" in text
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["event"] == "scene_open"
    assert entry["tool"] == "open_scene"
    assert entry["ok"] is False
    assert entry["reason"] == "confirm_required"
    assert_chain(env)


def test_open_scene_success(env) -> None:
    call_json("save_scene", {"name": "openme"})
    data = call_json("open_scene", {"name": "openme", "confirm": True})
    target = env.data / "scenes" / "openme.blend"
    assert data == {"opened": True, "name": "openme", "path": str(target)}
    script = env.addon.commands_of("execute_code")[-1]["params"]["code"]
    assert f"bpy.ops.wm.open_mainfile(filepath={json.dumps(str(target))})" in script
    entry = audit_entries(env)[-1]
    assert entry["event"] == "scene_open"
    assert entry["ok"] is True
    assert entry["name"] == "openme"
    assert entry["path"] == str(target)
    assert_chain(env)
    assert_no_raw(env, "open_mainfile", "bpy.ops.wm")


def test_open_scene_missing_file(env) -> None:
    text = call_text("open_scene", {"name": "nope", "confirm": True})
    assert text.startswith("Error: scene 'nope' not found in ")
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["reason"] == "not_found"
    assert_chain(env)


@pytest.mark.parametrize("bad_name", ["../evil", "a/b", ".hidden", "x" * 65])
def test_open_scene_rejects_bad_names(env, bad_name: str) -> None:
    text = call_text("open_scene", {"name": bad_name, "confirm": True})
    assert text.startswith("Error: invalid scene name:")
    assert env.addon.commands == []
    assert audit_entries(env)[-1]["reason"] == "invalid_name"


def test_open_scene_rejects_symlink_escape(env) -> None:
    outside = env.tmp / "outside.blend"
    outside.write_bytes(b"ORIGINAL")
    scenes = env.data / "scenes"
    scenes.mkdir(parents=True)
    os.symlink(outside, scenes / "link.blend")
    text = call_text("open_scene", {"name": "link", "confirm": True})
    assert text.startswith("Error: invalid scene name:")
    assert "escapes the scenes directory" in text
    assert env.addon.commands == []
    assert audit_entries(env)[-1]["reason"] == "invalid_name"


def test_open_scene_addon_error(env) -> None:
    scenes = env.data / "scenes"
    scenes.mkdir(parents=True)
    (scenes / "corrupt.blend").write_bytes(b"not really a blend")
    env.addon.open_error = "Failed to read blend file"
    text = call_text("open_scene", {"name": "corrupt", "confirm": True})
    assert text.startswith("Error: open_scene failed:")
    assert "Failed to read blend file" in text
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["reason"] == "addon_error"
    assert_chain(env)


def test_open_scene_missing_marker(env) -> None:
    scenes = env.data / "scenes"
    scenes.mkdir(parents=True)
    (scenes / "manual.blend").write_bytes(b"blend data")
    env.addon.open_no_marker = True
    text = call_text("open_scene", {"name": "manual", "confirm": True})
    assert text.startswith("Error: open_scene failed:")
    assert "did not report an open result" in text
    assert audit_entries(env)[-1]["reason"] == "no_marker"


# ---------------------------------------------------------------------------
# reset_scene
# ---------------------------------------------------------------------------


def test_reset_scene_requires_confirm(env) -> None:
    text = call_text("reset_scene", {})
    assert text.startswith("Error: confirm=true is required to reset the scene")
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["event"] == "scene_reset"
    assert entry["tool"] == "reset_scene"
    assert entry["ok"] is False
    assert entry["reason"] == "confirm_required"
    assert_chain(env)


def test_reset_scene_success_uses_read_homefile(env) -> None:
    data = call_json("reset_scene", {"confirm": True})
    assert data == {"reset": True, "method": "read_homefile", "removed": 0}
    script = env.addon.commands_of("execute_code")[-1]["params"]["code"]
    assert "bpy.ops.wm.read_homefile(use_empty=True)" in script
    assert "read_factory_settings" not in script
    # fallback path in the script removes objects when the operator fails
    assert "bpy.data.objects.remove(obj, do_unlink=True)" in script
    entry = audit_entries(env)[-1]
    assert entry["event"] == "scene_reset"
    assert entry["ok"] is True
    assert entry["method"] == "read_homefile"
    assert entry["removed"] == 0
    assert_chain(env)


def test_reset_scene_operator_failure_falls_back_to_removing_objects(env) -> None:
    env.addon.reset_operator_fails = True
    data = call_json("reset_scene", {"confirm": True})
    assert data == {"reset": True, "method": "remove_objects", "removed": 3}
    entry = audit_entries(env)[-1]
    assert entry["ok"] is True
    assert entry["method"] == "remove_objects"
    assert entry["removed"] == 3
    assert_chain(env)


def test_reset_scene_addon_error(env) -> None:
    env.addon.reset_error = "reset failed catastrophically"
    text = call_text("reset_scene", {"confirm": True})
    assert text.startswith("Error: reset_scene failed:")
    assert "reset failed catastrophically" in text
    assert audit_entries(env)[-1]["reason"] == "addon_error"


def test_reset_scene_missing_marker(env) -> None:
    env.addon.reset_no_marker = True
    text = call_text("reset_scene", {"confirm": True})
    assert text.startswith("Error: reset_scene failed:")
    assert "did not report a reset result" in text
    assert audit_entries(env)[-1]["reason"] == "no_marker"


# ---------------------------------------------------------------------------
# execute_blender_code
# ---------------------------------------------------------------------------

CODE = 'import bpy\nprint("hello from blender")\n'
DANGEROUS_CODE = 'import os\nos.system("SECRET_CMD_XYZ")\n'


def test_execute_code_disabled_by_default(env) -> None:
    text = call_text("execute_blender_code", {"code": CODE})
    assert text.startswith("Error: execute_blender_code is disabled.")
    assert "BLENDER_MCP_ALLOW_CODE_EXEC=true" in text
    assert "tools.allowCodeExec=true" in text
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["event"] == "code_exec"
    assert entry["tool"] == "execute_blender_code"
    assert entry["ok"] is False
    assert entry["outcome"] == "error"
    assert entry["reason"] == "disabled"
    assert entry["code_sha256"] == sha256_hex(CODE)
    assert entry["code_bytes"] == len(CODE.encode("utf-8"))
    assert entry["safe_mode"] is True
    assert "code" not in entry
    assert_chain(env)
    assert_no_raw(env, "hello from blender", "import bpy", "print(")


def test_execute_code_allowed_with_safe_mode_default(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    text = call_text("execute_blender_code", {"code": CODE})
    assert text == "Code executed successfully: hello from blender\n"
    commands = env.addon.commands_of("execute_code")
    assert len(commands) == 1
    assert commands[0]["params"] == {"code": CODE}
    entry = audit_entries(env)[-1]
    assert entry["event"] == "code_exec"
    assert entry["ok"] is True
    assert entry["outcome"] == "ok"
    assert entry["safe_mode"] is True
    assert "reason" not in entry
    assert entry["code_sha256"] == sha256_hex(CODE)
    assert entry["code_bytes"] == len(CODE.encode("utf-8"))
    assert_chain(env)
    assert_no_raw(env, "hello from blender", "import bpy", "print(")


def test_execute_code_safe_mode_rejects_and_never_calls_blender(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    text = call_text("execute_blender_code", {"code": DANGEROUS_CODE})
    assert text.startswith("Rejected by safe mode - line 1:")
    assert "blocked module 'os'" in text
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["event"] == "code_exec"
    assert entry["ok"] is False
    assert entry["outcome"] == "error"
    assert entry["reason"] == "safe_mode"
    assert entry["safe_mode"] is True
    assert entry["code_sha256"] == sha256_hex(DANGEROUS_CODE)
    assert entry["code_bytes"] == len(DANGEROUS_CODE.encode("utf-8"))
    assert_chain(env)
    assert_no_raw(env, "SECRET_CMD_XYZ", "os.system", "import os")


@pytest.mark.parametrize(
    ("code", "fragment"),
    [
        ('eval("1+1")', "banned builtin 'eval'"),
        ('open("/etc/passwd")', "banned builtin 'open'"),
        ("import subprocess\nsubprocess.run(['ls'])", "blocked module 'subprocess'"),
        ("import bpy\nbpy.app.handlers.load_post.append(None)", "bpy.app.handlers"),
        ("x = ().__class__.__bases__", "dunder attribute"),
        ('import bpy\nbpy.ops.wm.open_mainfile(filepath="/x.blend", use_scripts=True)', "use_scripts"),
        ('import bpy\nbpy.data.texts.new("x")', "bpy.data.texts"),
        ('import bpy\nbpy.ops.wm.append(filepath="/x.blend")', "bpy.ops.wm.append"),
    ],
)
def test_execute_code_safe_mode_blocks_each_dangerous_class(env, monkeypatch, code: str, fragment: str) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    text = call_text("execute_blender_code", {"code": code})
    assert text.startswith("Rejected by safe mode - line ")
    assert fragment in text
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False and entry["reason"] == "safe_mode"
    assert_chain(env)


def test_execute_code_allows_ordinary_modelling(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    code = (
        "import bpy\n"
        "bpy.ops.mesh.primitive_cube_add(size=2, location=(0, 0, 1))\n"
        'print("cube added")\n'
    )
    text = call_text("execute_blender_code", {"code": code})
    assert text == "Code executed successfully: cube added\n"
    assert env.addon.commands_of("execute_code")[0]["params"]["code"] == code
    assert audit_entries(env)[-1]["ok"] is True


def test_execute_code_size_cap_applies_in_safe_mode(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    monkeypatch.setenv("BLENDER_MCP_MAX_CODE_BYTES", "16")
    code = 'print("' + "a" * 40 + '")\n'
    text = call_text("execute_blender_code", {"code": code})
    assert text.startswith("Error: code is too large (")
    assert "maximum is 16 bytes" in text
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["outcome"] == "error"
    assert entry["reason"] == "too_large"
    assert entry["code_sha256"] == sha256_hex(code)
    assert_chain(env)
    assert_no_raw(env, "aaaa", "print(")


def test_execute_code_size_cap_applies_with_safe_mode_off(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    monkeypatch.setenv("BLENDER_MCP_SAFE_MODE", "false")
    monkeypatch.setenv("BLENDER_MCP_MAX_CODE_BYTES", "8")
    text = call_text("execute_blender_code", {"code": "import os\nprint(1)"})
    assert text.startswith("Error: code is too large")
    assert env.addon.commands == []
    entry = audit_entries(env)[-1]
    assert entry["reason"] == "too_large"
    assert entry["safe_mode"] is False


def test_execute_code_safe_mode_off_allows_dangerous_code(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    monkeypatch.setenv("BLENDER_MCP_SAFE_MODE", "false")
    code = 'import os\nprint("guard off")\n'
    text = call_text("execute_blender_code", {"code": code})
    assert text == "Code executed successfully: guard off\n"
    assert env.addon.commands_of("execute_code")[0]["params"]["code"] == code
    entry = audit_entries(env)[-1]
    assert entry["ok"] is True
    assert entry["safe_mode"] is False
    assert_chain(env)
    assert_no_raw(env, "guard off", "import os")


def test_execute_code_renders_traceback_from_addon_error(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    code = 'raise RuntimeError("boom")\n'
    text = call_text("execute_blender_code", {"code": code})
    assert text.startswith("Error executing code: RuntimeError: simulated failure")
    assert "Traceback (most recent call last):" in text
    assert 'File "<blender>", line 1' in text
    assert "RuntimeError: simulated failure" in text
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["outcome"] == "error"
    assert entry["reason"] == "addon_error"
    assert_chain(env)
    assert_no_raw(env, "boom", "raise ", "RuntimeError", "Traceback")


def test_execute_code_plain_addon_error(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    env.addon.exec_error = "Blender crashed while executing"
    text = call_text("execute_blender_code", {"code": 'print("x")'})
    assert text == "Error executing code: Blender crashed while executing"
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["reason"] == "addon_error"


def test_execute_code_unreachable_addon(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    monkeypatch.setenv("BLENDER_PORT", str(free_port()))
    server._close_client()
    text = call_text("execute_blender_code", {"code": 'print("x")'})
    assert text.startswith("Error executing code:")
    assert "could not connect" in text
    entry = audit_entries(env)[-1]
    assert entry["ok"] is False
    assert entry["outcome"] == "error"
    assert entry["reason"] == "transport_error"
    assert_chain(env)


# ---------------------------------------------------------------------------
# Audit trail: chain across events, disable, override, best-effort
# ---------------------------------------------------------------------------


def test_audit_chain_across_all_events(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "true")
    call_json("save_scene", {"name": "chain1"})
    call_json("open_scene", {"name": "chain1", "confirm": True})
    call_json("reset_scene", {"confirm": True})
    call_text("execute_blender_code", {"code": DANGEROUS_CODE})  # rejected
    call_text("execute_blender_code", {"code": 'print("ok")'})  # executed
    entries = audit_entries(env)
    assert [entry["event"] for entry in entries] == [
        "scene_save",
        "scene_open",
        "scene_reset",
        "code_exec",
        "code_exec",
    ]
    assert [entry["ok"] for entry in entries] == [True, True, True, False, True]
    for entry in entries:
        assert entry["tool"]
        assert AUDIT_TS_RE.match(entry["ts"]), entry["ts"]
        assert "prev_sha256" in entry
    report = verify_audit_chain(str(audit_path(env)))
    assert report["ok"] is True, report
    assert report["entries"] == 5
    assert report["legacy_entries"] == 0
    assert report["first_bad_line"] is None
    assert_no_raw(env, "SECRET_CMD_XYZ", "os.system", "print(")


def test_audit_disabled_writes_nothing(env, monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_AUDIT_ENABLED", "false")
    call_json("save_scene", {"name": "noaudit"})
    call_text("execute_blender_code", {"code": CODE})
    assert not audit_path(env).exists()
    assert not list(env.data.rglob("*.jsonl"))


def test_audit_file_override(env, monkeypatch) -> None:
    custom = env.tmp / "custom" / "audit.jsonl"
    monkeypatch.setenv("BLENDER_MCP_AUDIT_FILE", str(custom))
    call_json("save_scene", {"name": "custom"})
    assert custom.is_file()
    assert not audit_path(env).exists()
    report = verify_audit_chain(str(custom))
    assert report["ok"] is True
    assert report["entries"] == 1


def test_audit_failure_is_best_effort(env, monkeypatch) -> None:
    blocker = env.tmp / "audit-blocker"
    blocker.write_text("i am a file")
    monkeypatch.setenv("BLENDER_MCP_AUDIT_FILE", str(blocker / "audit.jsonl"))
    data = call_json("save_scene", {"name": "best-effort"})
    assert data["saved"] is True
    assert not audit_path(env).exists()
    assert (env.data / "scenes" / "best-effort.blend").is_file()


def test_audit_appends_stay_chained_under_concurrent_calls(env) -> None:
    from concurrent.futures import ThreadPoolExecutor

    def one(index: int) -> str:
        return call_text("execute_blender_code", {"code": 'print("x")'})

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(one, range(8)))
    assert all(result.startswith("Error: execute_blender_code is disabled.") for result in results)
    entries = audit_entries(env)
    assert len(entries) == 8
    assert all(entry["event"] == "code_exec" and entry["reason"] == "disabled" for entry in entries)
    assert_chain(env)


# ---------------------------------------------------------------------------
# Env parsing, logging, data dirs
# ---------------------------------------------------------------------------


def test_env_defaults(monkeypatch) -> None:
    for var in (
        "BLENDER_HOST",
        "BLENDER_PORT",
        "BLENDER_MCP_DATA_DIR",
        "BLENDER_MCP_ALLOW_CODE_EXEC",
        "BLENDER_MCP_SAFE_MODE",
        "BLENDER_MCP_MAX_CODE_BYTES",
        "BLENDER_MCP_TIMEOUT_SECONDS",
        "BLENDER_MCP_AUDIT_ENABLED",
        "BLENDER_MCP_METRICS_ENABLED",
        "BLENDER_MCP_AUDIT_FILE",
        "BLENDER_MCP_LOG_LEVEL",
    ):
        monkeypatch.delenv(var, raising=False)
    assert server._blender_host() == "127.0.0.1"
    assert server._blender_port() == 9876
    assert server._timeout_seconds() == 180.0
    assert server._allow_code_exec() is False
    assert server._safe_mode() is True
    assert server._max_code_bytes() == 65536
    assert server._audit_enabled() is True
    assert server._metrics_enabled() is False
    assert server._data_dir() == server.Path("/data")
    assert server._audit_path() == server.Path("/data/.audit.jsonl")
    assert server._log_level() == logging.INFO


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1", True),
        ("true", True),
        ("TRUE", True),
        ("yes", True),
        ("on", True),
        ("0", False),
        ("false", False),
        ("False", False),
        ("no", False),
        ("off", False),
    ],
)
def test_env_flag_parsing(monkeypatch, raw: str, expected: bool) -> None:
    monkeypatch.setenv("BLENDER_MCP_SAFE_MODE", raw)
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", raw)
    monkeypatch.setenv("BLENDER_MCP_AUDIT_ENABLED", raw)
    monkeypatch.setenv("BLENDER_MCP_METRICS_ENABLED", raw)
    assert server._safe_mode() is expected
    assert server._allow_code_exec() is expected
    assert server._audit_enabled() is expected
    assert server._metrics_enabled() is expected


def test_env_flag_defaults_on_empty_and_unknown(monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_SAFE_MODE", "")
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "")
    monkeypatch.setenv("BLENDER_MCP_AUDIT_ENABLED", "")
    monkeypatch.setenv("BLENDER_MCP_METRICS_ENABLED", "")
    assert server._safe_mode() is True
    assert server._allow_code_exec() is False
    assert server._audit_enabled() is True
    assert server._metrics_enabled() is False
    monkeypatch.setenv("BLENDER_MCP_SAFE_MODE", "maybe")
    assert server._safe_mode() is True
    monkeypatch.setenv("BLENDER_MCP_ALLOW_CODE_EXEC", "maybe")
    assert server._allow_code_exec() is False


def test_env_numeric_parsing_and_fallbacks(monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_MAX_CODE_BYTES", "1024")
    monkeypatch.setenv("BLENDER_MCP_TIMEOUT_SECONDS", "2.5")
    monkeypatch.setenv("BLENDER_PORT", "9999")
    assert server._max_code_bytes() == 1024
    assert server._timeout_seconds() == 2.5
    assert server._blender_port() == 9999
    monkeypatch.setenv("BLENDER_MCP_MAX_CODE_BYTES", "not-a-number")
    monkeypatch.setenv("BLENDER_MCP_TIMEOUT_SECONDS", "0")
    monkeypatch.setenv("BLENDER_PORT", "")
    assert server._max_code_bytes() == 65536
    assert server._timeout_seconds() == 180.0
    assert server._blender_port() == 9876
    monkeypatch.setenv("BLENDER_MCP_MAX_CODE_BYTES", "-5")
    assert server._max_code_bytes() == 65536


def test_log_level_parsing_and_configuration(monkeypatch) -> None:
    monkeypatch.setenv("BLENDER_MCP_LOG_LEVEL", "debug")
    assert server._log_level() == logging.DEBUG
    monkeypatch.setenv("BLENDER_MCP_LOG_LEVEL", "WARNING")
    assert server._log_level() == logging.WARNING
    monkeypatch.setenv("BLENDER_MCP_LOG_LEVEL", "bogus")
    assert server._log_level() == logging.INFO
    monkeypatch.delenv("BLENDER_MCP_LOG_LEVEL")
    assert server._log_level() == logging.INFO
    calls: list[dict] = []
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: calls.append(kwargs))
    old_level = server.logger.level
    try:
        monkeypatch.setenv("BLENDER_MCP_LOG_LEVEL", "DEBUG")
        server._configure_logging()
        assert calls and calls[0]["level"] == logging.DEBUG
        assert server.logger.level == logging.DEBUG
    finally:
        server.logger.setLevel(old_level)


def test_ensure_dirs_creates_and_tolerates_failure(env, monkeypatch) -> None:
    fresh = env.tmp / "fresh-data"
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(fresh))
    assert server._ensure_dirs() is True
    for sub in ("scenes", "renders", ".tmp"):
        assert (fresh / sub).is_dir()
    blocker = env.tmp / "file-blocker"
    blocker.write_text("x")
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(blocker))
    assert server._ensure_dirs() is False  # never raises


def test_tools_create_data_subdirs_lazily(env, monkeypatch) -> None:
    fresh = env.tmp / "lazy-data"
    monkeypatch.setenv("BLENDER_MCP_DATA_DIR", str(fresh))
    data = call_json("list_scenes")
    assert data == {"count": 0, "scenes": []}
    assert (fresh / "scenes").is_dir()
    # viewport writes renders/ and .tmp/ even if startup never ran
    result = call_tool("look", {"mode": "viewport", "max_size": 200, "base64": True})
    assert [content.type for content in result.content] == ["image", "text"]
    assert (fresh / "renders").is_dir()
    assert (fresh / ".tmp").is_dir()
    assert list((fresh / "renders").glob("viewport-*.png"))


def test_audit_caller_key_fingerprint_helper_matches_mcp_auth() -> None:
    # The audit package's key_fingerprint and mcp_auth's internal fingerprint
    # use the same sha256[:12] convention; callers are captured by mcp_auth.
    assert key_fingerprint("test-key") == "sha256:" + hashlib.sha256(b"test-key").hexdigest()[:12]
