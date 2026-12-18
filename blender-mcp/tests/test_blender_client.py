"""Tests for the raw JSON-over-TCP Blender add-on client + the FakeAddon used by
the tool tests.

Everything here is offline and Blender-free: FakeAddon is a threaded TCP server
that speaks the upstream add-on's protocol (raw JSON objects, no framing),
including split chunks, delayed replies, error responses, unicode, oversized
replies, dropped connections and the server-authored trusted-script markers
(execute_code emulation for scene/save/open/reset/camera renders, plus viewport
PNG writes).

Run: python -m pytest tests/test_blender_client.py -q
"""

from __future__ import annotations

import ast
import functools
import json
import re
import socket
import struct
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JSON_MARKER = "__BLENDER_MCP_JSON__"
RENDER_MARKER = "__BLENDER_MCP_RENDER__"


# ---------------------------------------------------------------------------
# Helpers: PNG bytes, free port, script parsing
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=32)
def make_png(width: int = 64, height: int = 36) -> bytes:
    """A real, decodable PNG (solid black) so header/dimension checks work."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    row = b"\x00" + b"\x00\x00\x00" * width
    raw = row * height
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return PNG_MAGIC + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


def free_port() -> int:
    """An unused loopback TCP port (bind then close)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _extract_filepath(code: str, opname: str) -> str:
    match = re.search(opname + r'\(filepath=("(?:[^"\\]|\\.)*")', code)
    if not match:
        raise ValueError(f"{opname}: no filepath literal in script")
    return json.loads(match.group(1))


def _script_int(code: str, name: str) -> int:
    match = re.search(rf"^{re.escape(name)} = (\d+)$", code, re.MULTILINE)
    if not match:
        raise ValueError(f"no {name} line in script")
    return int(match.group(1))


def _script_path(code: str, name: str) -> str:
    match = re.search(rf'^{re.escape(name)} = (".*")$', code, re.MULTILINE)
    if not match:
        raise ValueError(f"no {name} line in script")
    return json.loads(match.group(1))


def _emulate_prints(code: str) -> str:
    """Best-effort print() capture for plain scripts driven through the fake."""
    lines: list[str] = []
    pattern = re.compile(r"""print\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\)""")
    for match in pattern.finditer(code):
        try:
            lines.append(str(ast.literal_eval(match.group(1))))
        except (ValueError, SyntaxError):
            continue
    return "".join(line + "\n" for line in lines)


def default_scene() -> dict:
    return {
        "name": "Scene",
        "object_count": 3,
        "objects": [
            {"name": "Cube", "type": "MESH", "location": [0.0, 0.0, 1.0], "dimensions": [2.0, 2.0, 2.0], "parent": None},
            {"name": "Camera", "type": "CAMERA", "location": [7.0, -6.0, 5.0], "dimensions": [0.0, 0.0, 0.0], "parent": None},
            {"name": "Light", "type": "LIGHT", "location": [4.0, 1.0, 6.0], "dimensions": [0.0, 0.0, 0.0], "parent": "Cube"},
        ],
        "materials": ["Metal", "Wood"],
        "collections": ["Collection"],
        "active_camera": "Camera",
        "render_engine": "CYCLES",
        "resolution": [1920, 1080],
        "frame_start": 1,
        "frame_end": 250,
        "frame_current": 1,
        "file_path": "/data/scenes/demo.blend",
    }


class FakeAddon:
    """A threaded TCP server speaking the upstream Blender add-on's protocol.

    Raw JSON request/response objects over TCP, no newline framing.  Knobs let
    tests exercise split chunks, delays/timeouts, add-on errors, connection
    drops, oversized responses, unicode, and every trusted-script marker the
    server relies on (scene info, save/open/reset, camera render) plus the
    viewport PNG write.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((host, port))
        self._listener.listen(8)
        self.port = int(self._listener.getsockname()[1])
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._conns: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self.commands: list[dict] = []
        self.connection_count = 0
        self._accept_thread = threading.Thread(target=self._accept_loop, name=f"fake-addon-{self.port}", daemon=True)

        # behaviour knobs
        self.split_chunks = False
        self.chunk_size = 3
        self.chunk_delay = 0.0
        self.delay_by_type: dict[str, float] = {}
        self.fail_types: dict[str, str] = {}
        self.raw_override: dict[str, bytes] = {}
        self.close_after_reply = 0
        self.ping_pong = True
        self.ping_ok_but_info_error = False
        self.exec_error: str | None = None
        self.exec_stdout = ""
        self.scene = default_scene()
        self.objects: dict[str, dict] = {
            "Cube": {
                "name": "Cube",
                "type": "MESH",
                "location": [0.0, 0.0, 1.0],
                "rotation": [0.0, 0.0, 0.0],
                "scale": [1.0, 1.0, 1.0],
                "visible": True,
                "materials": ["Metal"],
                "world_bounding_box": [[-1.0, -1.0, 0.0], [1.0, 1.0, 2.0]],
                "mesh": {"vertices": 8, "edges": 12, "polygons": 6},
            }
        }
        self.info = {
            "name": "BlenderMCP",
            "addon_version": [2, 6, 6],
            "protocol_version": 21,
            "capabilities": ["execute_code", "get_addon_info", "get_object_info", "get_scene_info"],
            "blender_version": "4.5.3 LTS",
        }
        # trusted-script failure knobs
        self.scene_script_fails = False
        self.scene_script_no_marker = False
        self.save_error: str | None = None
        self.save_writes_file = True
        self.open_error: str | None = None
        self.open_no_marker = False
        self.reset_error: str | None = None
        self.reset_no_marker = False
        self.reset_operator_fails = False
        self.camera_script_fails = False
        self.camera_no_marker = False
        # viewport knobs
        self.viewport_error: str | None = None
        self.viewport_status_error: str | None = None
        self.viewport_no_file = False
        self.viewport_bad_png = False

    # -- lifecycle ------------------------------------------------------------

    def start(self) -> FakeAddon:
        self._accept_thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=2.0)

    def command_types(self) -> list[str]:
        with self._lock:
            return [command.get("type", "") for command in self.commands]

    def commands_of(self, command_type: str) -> list[dict]:
        with self._lock:
            return [command for command in self.commands if command.get("type") == command_type]

    # -- server loop ----------------------------------------------------------

    def _accept_loop(self) -> None:
        self._listener.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _addr = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self.connection_count += 1
                self._conns.append(conn)
            thread = threading.Thread(target=self._serve_conn, args=(conn,), daemon=True)
            with self._lock:
                self._threads.append(thread)
            thread.start()

    def _serve_conn(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        buffer = b""
        replies = 0
        try:
            while not self._stop.is_set():
                try:
                    data = conn.recv(8192)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not data:
                    break
                buffer += data
                try:
                    request = json.loads(buffer.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                buffer = b""
                if not isinstance(request, dict):
                    break
                with self._lock:
                    self.commands.append(request)
                response = self._handle(request)
                payload = (
                    bytes(response)
                    if isinstance(response, (bytes, bytearray))
                    else json.dumps(response, ensure_ascii=False).encode("utf-8")
                )
                try:
                    if self.split_chunks:
                        for index in range(0, len(payload), self.chunk_size):
                            conn.sendall(payload[index : index + self.chunk_size])
                            if self.chunk_delay:
                                time.sleep(self.chunk_delay)
                    else:
                        conn.sendall(payload)
                except OSError:
                    break
                replies += 1
                if self.close_after_reply and replies >= self.close_after_reply:
                    break
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # -- request handling -----------------------------------------------------

    def _handle(self, request: dict):
        command_type = request.get("type", "")
        params = request.get("params") or {}
        delay = self.delay_by_type.get(command_type, 0.0)
        if delay:
            time.sleep(delay)
        if command_type in self.raw_override:
            return self.raw_override[command_type]
        if command_type in self.fail_types:
            return {"status": "error", "message": self.fail_types[command_type]}
        if command_type == "ping":
            return {"status": "success", "result": {"pong": True} if self.ping_pong else {"pong": False}}
        if command_type == "get_addon_info":
            if self.ping_ok_but_info_error:
                return {"status": "error", "message": "handshake failed"}
            return {"status": "success", "result": dict(self.info)}
        if command_type == "get_scene_info":
            scene = self.scene
            return {
                "status": "success",
                "result": {
                    "name": scene["name"],
                    "object_count": scene["object_count"],
                    "objects": [
                        {"name": obj["name"], "type": obj["type"], "location": obj["location"]}
                        for obj in scene["objects"][:10]
                    ],
                    "materials_count": len(scene["materials"]),
                },
            }
        if command_type == "get_object_info":
            name = params.get("name", "")
            obj = self.objects.get(name)
            if obj is None:
                return {"status": "error", "message": f"Object not found: {name}"}
            return {"status": "success", "result": obj}
        if command_type == "get_viewport_screenshot":
            return self._viewport(params)
        if command_type == "execute_code":
            return self._execute_code(params.get("code", ""))
        return {"status": "success", "result": {"echo": params}}

    def _viewport(self, params: dict) -> dict:
        if self.viewport_status_error:
            return {"status": "error", "message": self.viewport_status_error}
        filepath = params.get("filepath", "")
        max_size = int(params.get("max_size", 800))
        if self.viewport_error:
            return {"status": "success", "result": {"error": self.viewport_error}}
        width = max(1, min(max_size, 2048))
        height = max(1, round(width * 9 / 16))
        if not self.viewport_no_file:
            target = Path(filepath)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"this is not a png" if self.viewport_bad_png else make_png(width, height))
        return {
            "status": "success",
            "result": {"success": True, "width": width, "height": height, "filepath": filepath, "method": "offscreen"},
        }

    @staticmethod
    def _marker(payload: dict, marker: str = JSON_MARKER) -> str:
        return marker + json.dumps(payload) + "\n"

    @staticmethod
    def _exec_ok(stdout: str) -> dict:
        return {"status": "success", "result": {"executed": True, "result": stdout}}

    def _execute_code(self, code: str) -> dict:
        try:
            if "save_as_mainfile" in code:
                if self.save_error:
                    return {"status": "error", "message": self.save_error}
                path = _extract_filepath(code, "save_as_mainfile")
                if self.save_writes_file:
                    target = Path(path)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(b"BLENDER-v405-FAKE:" + target.name.encode("utf-8"))
                return self._exec_ok(self._marker({"saved": True, "filepath": path}))
            if "open_mainfile" in code:
                if self.open_error:
                    return {"status": "error", "message": self.open_error}
                if self.open_no_marker:
                    return self._exec_ok("")
                path = _extract_filepath(code, "open_mainfile")
                return self._exec_ok(self._marker({"opened": True, "filepath": path}))
            if "read_homefile" in code:
                if self.reset_error:
                    return {"status": "error", "message": self.reset_error}
                if self.reset_no_marker:
                    return self._exec_ok("")
                if self.reset_operator_fails:
                    payload = {"reset": True, "method": "remove_objects", "removed": len(self.scene["objects"])}
                else:
                    payload = {"reset": True, "method": "read_homefile", "removed": 0}
                return self._exec_ok(self._marker(payload))
            if RENDER_MARKER in code:
                if self.camera_script_fails:
                    return {"status": "error", "message": json.dumps({"exception_type": "RuntimeError", "message": "Cycles render failed", "traceback": "Traceback (most recent call last):\n  File \"<blender>\", line 40, in <module>\nRuntimeError: Cycles render failed"})}
                if self.camera_no_marker:
                    return self._exec_ok("")
                out_path = Path(_script_path(code, "OUTPUT_PATH"))
                samples = _script_int(code, "SAMPLES")
                target = _script_int(code, "TARGET_LONGEST")
                width = max(1, target)
                height = max(1, round(width * 9 / 16))
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(make_png(width, height))
                payload = {
                    "path": str(out_path),
                    "engine": "CYCLES",
                    "samples": samples,
                    "resolution": [width, height],
                    "seconds": 0.42,
                }
                return self._exec_ok(self._marker(payload, RENDER_MARKER))
            if JSON_MARKER in code and "object_count" in code:
                if self.scene_script_fails:
                    return {"status": "error", "message": json.dumps({"exception_type": "RuntimeError", "message": "scene script failed", "traceback": "Traceback (most recent call last):\n  File \"<blender>\", line 5, in <module>\nRuntimeError: scene script failed"})}
                if self.scene_script_no_marker:
                    return self._exec_ok("")
                limit = _script_int(code, "LIMIT")
                scene = self.scene
                objects = scene["objects"][:limit]
                payload = dict(scene)
                payload["objects"] = objects
                payload["shown"] = len(objects)
                payload["materials"] = scene["materials"][:50]
                payload["collections"] = scene["collections"][:50]
                return self._exec_ok(self._marker(payload))
            # Plain user code: emulate stdout capture and exception payloads.
            if self.exec_error is not None:
                return {"status": "error", "message": self.exec_error}
            if "raise " in code:
                detail = {
                    "exception_type": "RuntimeError",
                    "message": "simulated failure",
                    "traceback": "Traceback (most recent call last):\n  File \"<blender>\", line 1, in <module>\nRuntimeError: simulated failure",
                }
                return {"status": "error", "message": json.dumps(detail)}
            stdout = self.exec_stdout or _emulate_prints(code)
            return self._exec_ok(stdout)
        except (OSError, ValueError) as exc:
            return {"status": "error", "message": f"fake addon internal error: {exc}"}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def fake():
    addon = FakeAddon().start()
    try:
        yield addon
    finally:
        addon.stop()


@pytest.fixture()
def client(fake):
    from blender_mcp.blender_client import BlenderClient

    conn = BlenderClient(fake.host, fake.port, timeout=3.0)
    try:
        yield conn
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Fake sanity (the fake itself is the test double for test_tools.py too)
# ---------------------------------------------------------------------------


def test_fake_raw_protocol_is_json_without_newline(fake) -> None:
    with socket.create_connection((fake.host, fake.port), timeout=2) as sock:
        sock.sendall(json.dumps({"type": "echo", "params": {"n": 1}}).encode())
        data = sock.recv(65536)
    assert not data.endswith(b"\n")
    assert json.loads(data) == {"status": "success", "result": {"echo": {"n": 1}}}
    assert fake.commands == [{"type": "echo", "params": {"n": 1}}]


def test_make_png_is_a_real_png() -> None:
    data = make_png(32, 18)
    assert data.startswith(PNG_MAGIC)
    assert data[12:16] == b"IHDR"
    assert int.from_bytes(data[16:20], "big") == 32
    assert int.from_bytes(data[20:24], "big") == 18


# ---------------------------------------------------------------------------
# Client behaviour
# ---------------------------------------------------------------------------


def test_ping_reuses_one_persistent_connection(client, fake) -> None:
    assert client.ping() == {"pong": True}
    assert client.ping() == {"pong": True}
    assert fake.command_types() == ["ping", "ping"]
    assert fake.commands[0] == {"type": "ping", "params": {}}
    assert fake.connection_count == 1


def test_get_addon_info_and_scene_and_object(client, fake) -> None:
    info = client.get_addon_info()
    assert info["addon_version"] == [2, 6, 6]
    assert info["protocol_version"] == 21
    assert info["blender_version"] == "4.5.3 LTS"
    scene = client.get_scene_info()
    assert scene["name"] == "Scene"
    assert scene["object_count"] == 3
    assert len(scene["objects"]) == 3
    assert scene["materials_count"] == 2
    obj = client.get_object_info("Cube")
    assert obj["type"] == "MESH"
    assert obj["mesh"]["polygons"] == 6
    types = fake.command_types()
    assert types == ["get_addon_info", "get_scene_info", "get_object_info"]
    assert fake.commands[2]["params"] == {"name": "Cube"}


def test_get_object_info_missing_raises_addon_error(client) -> None:
    from blender_mcp.blender_client import BlenderError

    with pytest.raises(BlenderError) as excinfo:
        client.get_object_info("Ghost")
    assert excinfo.value.kind == "addon"
    assert excinfo.value.message == "Object not found: Ghost"


def test_get_viewport_screenshot_params_and_file(client, fake, tmp_path) -> None:
    shot = tmp_path / "shot.png"
    result = client.get_viewport_screenshot(max_size=320, filepath=str(shot))
    assert result["success"] is True
    assert result["width"] == 320
    assert shot.is_file()
    assert shot.read_bytes().startswith(PNG_MAGIC)
    command = fake.commands_of("get_viewport_screenshot")[0]
    assert command["params"] == {"max_size": 320, "filepath": str(shot), "format": "png"}


def test_execute_code_returns_captured_stdout(client) -> None:
    result = client.execute_code('print("hello from blender")')
    assert result["executed"] is True
    assert result["result"] == "hello from blender\n"


def test_execute_code_error_message_is_addon_payload(client, fake) -> None:
    from blender_mcp.blender_client import BlenderError

    with pytest.raises(BlenderError) as excinfo:
        client.execute_code('raise RuntimeError("boom")')
    assert excinfo.value.kind == "addon"
    detail = json.loads(excinfo.value.message)
    assert detail["exception_type"] == "RuntimeError"
    assert "RuntimeError: simulated failure" in detail["traceback"]


def test_split_chunks_and_unicode_roundtrip(client, fake) -> None:
    fake.split_chunks = True
    fake.chunk_size = 3
    payload = {"text": "héllo 🎉 — ünïcode", "nested": {"k": "välue"}}
    result = client.send_command("echo", payload)
    assert result == {"echo": payload}
    assert client.ping() == {"pong": True}


def test_delayed_response_within_timeout_succeeds(fake) -> None:
    from blender_mcp.blender_client import BlenderClient

    fake.delay_by_type["ping"] = 0.15
    conn = BlenderClient(fake.host, fake.port, timeout=2.0)
    try:
        started = time.monotonic()
        assert conn.ping() == {"pong": True}
        elapsed = time.monotonic() - started
    finally:
        conn.close()
    assert elapsed >= 0.1


def test_timeout_raises_and_next_call_reconnects(fake) -> None:
    from blender_mcp.blender_client import BlenderClient, BlenderError

    fake.delay_by_type["ping"] = 1.2
    conn = BlenderClient(fake.host, fake.port, timeout=0.25)
    try:
        with pytest.raises(BlenderError) as excinfo:
            conn.ping()
        assert excinfo.value.kind == "transport"
        assert "timed out" in excinfo.value.message
        fake.delay_by_type["ping"] = 0.0
        assert conn.ping() == {"pong": True}
        assert fake.connection_count >= 2
    finally:
        conn.close()


def test_unreachable_addon_raises_transport_error() -> None:
    from blender_mcp.blender_client import BlenderClient, BlenderError

    conn = BlenderClient("127.0.0.1", free_port(), timeout=0.5)
    try:
        with pytest.raises(BlenderError) as excinfo:
            conn.ping()
        assert excinfo.value.kind == "transport"
        assert "could not connect" in excinfo.value.message
    finally:
        conn.close()


def test_reconnects_when_peer_closes_after_reply(fake) -> None:
    from blender_mcp.blender_client import BlenderClient

    fake.close_after_reply = 1
    conn = BlenderClient(fake.host, fake.port, timeout=2.0)
    try:
        assert conn.ping() == {"pong": True}
        assert conn.ping() == {"pong": True}
        assert fake.connection_count == 2
    finally:
        conn.close()


def test_close_then_reuse_reconnects(client, fake) -> None:
    assert client.ping() == {"pong": True}
    client.close()
    assert client.ping() == {"pong": True}
    assert fake.connection_count == 2


def test_error_response_without_message(client, fake) -> None:
    from blender_mcp.blender_client import BlenderError

    fake.raw_override["ping"] = b'{"status": "error"}'
    with pytest.raises(BlenderError) as excinfo:
        client.ping()
    assert excinfo.value.kind == "addon"
    assert "without a message" in excinfo.value.message


def test_non_object_response_is_protocol_error(client, fake) -> None:
    from blender_mcp.blender_client import BlenderError

    fake.raw_override["ping"] = b"[1, 2, 3]"
    with pytest.raises(BlenderError) as excinfo:
        client.ping()
    assert excinfo.value.kind == "protocol"


def test_oversized_response_is_rejected(fake) -> None:
    from blender_mcp.blender_client import BlenderClient, BlenderError

    fake.raw_override["ping"] = b'{"status": "success", "result": "' + b"x" * 5000 + b'"}'
    conn = BlenderClient(fake.host, fake.port, timeout=1.0, max_response_bytes=1024)
    try:
        with pytest.raises(BlenderError) as excinfo:
            conn.ping()
        assert excinfo.value.kind == "transport"
        assert "1024-byte limit" in excinfo.value.message
    finally:
        conn.close()


def test_invalid_command_inputs_are_rejected(client) -> None:
    from blender_mcp.blender_client import BlenderError

    with pytest.raises(BlenderError) as excinfo:
        client.send_command("")
    assert excinfo.value.kind == "protocol"
    with pytest.raises(BlenderError) as excinfo:
        client.send_command("echo", ["not", "a", "dict"])  # type: ignore[arg-type]
    assert excinfo.value.kind == "protocol"
    with pytest.raises(BlenderError) as excinfo:
        client.send_command("echo", {"bad": object()})
    assert excinfo.value.kind == "protocol"


def test_concurrent_callers_are_serialized_on_one_connection(client, fake) -> None:
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _i: client.send_command("echo", {"i": _i}), range(16)))
    assert all(result == {"echo": {"i": index}} for index, result in enumerate(results))
    assert len(fake.commands_of("echo")) == 16
    assert fake.connection_count == 1


def test_large_but_valid_response_is_buffered_across_chunks(client, fake) -> None:
    fake.split_chunks = True
    fake.chunk_size = 4096
    text = "y" * 50_000
    result = client.send_command("echo", {"blob": text})
    assert result == {"echo": {"blob": text}}
