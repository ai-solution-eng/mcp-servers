"""Raw JSON-over-TCP client for the upstream Blender add-on (mcp-for-blender 2.6.6).

Wire protocol (upstream ``addon.py``, unmodified, GPL-3.0-or-later): a plain
TCP socket carrying raw JSON objects — **no newline framing, no length prefix**.
One request is ``{"type": "<command>", "params": {...}}`` (encoded UTF-8);
one response is ``{"status": "success", "result": ...}`` or
``{"status": "error", "message": "..."}``.  The add-on's socket handler reads
until ``json.loads`` succeeds on the accumulated buffer and replies with one
``sendall(json.dumps(response))``, so the client mirrors that: it reads
chunks until the buffer parses as JSON, with a hard cap to stop a broken or
hostile peer from exhausting memory.

Concurrency: one request in flight at a time (a ``threading.Lock`` serializes
callers); the add-on processes commands one at a time on Blender's main
thread anyway.  A persistent socket is reused across calls and reconnected
when the peer has closed it; one reconnect+resend happens for a stale pooled
connection, but a command that TIMED OUT is never retried (a long render may
still be running in Blender — resending would duplicate the work).

This module is stdlib-only and Blender-free: tests drive it against a fake
TCP add-on.
"""

from __future__ import annotations

import json
import socket
import threading
from typing import Any

__all__ = ["DEFAULT_HOST", "DEFAULT_PORT", "DEFAULT_RESPONSE_LIMIT", "DEFAULT_TIMEOUT", "BlenderClient", "BlenderError"]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9876
DEFAULT_TIMEOUT = 180.0
#: Buffer cap for one response (16 MiB).  The add-on still sends the whole
#: object in one ``sendall``; this only bounds what the server will buffer.
DEFAULT_RESPONSE_LIMIT = 16 * 1024 * 1024


class BlenderError(Exception):
    """A failure talking to the Blender add-on.

    ``kind`` is ``"addon"`` for an add-on-reported error (``{"status":
    "error", "message": ...}`` — the message may be a JSON payload with
    exception details for ``execute_code``) and ``"transport"`` /
    ``"protocol"`` for connection, timeout, framing and response-cap
    failures.  ``retryable`` is true only for a stale pooled connection that
    failed before any response arrived.
    """

    def __init__(self, message: str, *, kind: str = "addon", retryable: bool = False):
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.retryable = retryable


class BlenderClient:
    """Thread-safe, persistent TCP client for the Blender add-on.

    Parameters
    ----------
    host:
        Add-on host (default 127.0.0.1 — the sidecar loopback).
    port:
        Add-on TCP port (default 9876).
    timeout:
        Per-command socket timeout in seconds (default 180 — long renders).
    max_response_bytes:
        Response buffer cap in bytes (default 16 MiB); a peer that sends more
        than this without a complete JSON object gets the socket closed and a
        ``BlenderError``.
    """

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        timeout: float = DEFAULT_TIMEOUT,
        *,
        max_response_bytes: int = DEFAULT_RESPONSE_LIMIT,
    ) -> None:
        self.host = str(host)
        self.port = int(port)
        self.timeout = float(timeout)
        self.max_response_bytes = int(max_response_bytes)
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()

    # -- connection lifecycle -------------------------------------------------

    def close(self) -> None:
        """Close the persistent socket (idempotent; safe from any thread)."""
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    # -- wire I/O -------------------------------------------------------------

    def _connect_locked(self) -> socket.socket:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except TimeoutError as exc:
            raise BlenderError(
                f"timed out after {self.timeout:g}s connecting to the Blender add-on at {self.host}:{self.port}",
                kind="transport",
            ) from exc
        except OSError as exc:
            raise BlenderError(
                f"could not connect to the Blender add-on at {self.host}:{self.port}: {exc}",
                kind="transport",
            ) from exc
        try:
            sock.settimeout(self.timeout)
            # Small requests, latency-sensitive: don't wait to coalesce.
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self._sock = sock
        return sock

    def _recv_response(self, sock: socket.socket) -> dict[str, Any]:
        """Read chunks until the buffer is one complete JSON object."""
        buffer = bytearray()
        while True:
            try:
                chunk = sock.recv(8192)
            except TimeoutError as exc:
                raise BlenderError(
                    f"timed out after {self.timeout:g}s waiting for the Blender add-on at {self.host}:{self.port}",
                    kind="transport",
                ) from exc
            except OSError as exc:
                raise BlenderError(
                    f"connection to the Blender add-on at {self.host}:{self.port} failed: {exc}",
                    kind="transport",
                    retryable=True,
                ) from exc
            if not chunk:
                raise BlenderError(
                    f"the Blender add-on at {self.host}:{self.port} closed the connection before replying",
                    kind="transport",
                    retryable=True,
                )
            buffer.extend(chunk)
            if len(buffer) > self.max_response_bytes:
                raise BlenderError(
                    f"response from the Blender add-on at {self.host}:{self.port} exceeded the "
                    f"{self.max_response_bytes}-byte limit",
                    kind="transport",
                )
            try:
                text = buffer.decode("utf-8")
            except UnicodeDecodeError:
                continue  # a multi-byte character is split across TCP chunks
            try:
                response = json.loads(text)
            except ValueError:
                continue  # incomplete JSON object; wait for more bytes
            if not isinstance(response, dict):
                raise BlenderError(
                    "protocol error: the Blender add-on returned a JSON value that is not an object",
                    kind="protocol",
                )
            return response

    def _request_locked(self, payload: bytes) -> dict[str, Any]:
        """Send one encoded request on a live socket and return the raw response."""
        reused = self._sock is not None
        try:
            sock = self._sock if reused else self._connect_locked()
            try:
                sock.sendall(payload)
            except TimeoutError as exc:
                raise BlenderError(
                    f"timed out after {self.timeout:g}s sending to the Blender add-on at {self.host}:{self.port}",
                    kind="transport",
                ) from exc
            except OSError as exc:
                raise BlenderError(
                    f"could not send to the Blender add-on at {self.host}:{self.port}: {exc}",
                    kind="transport",
                    retryable=reused,
                ) from exc
            return self._recv_response(sock)
        except BlenderError as exc:
            self._close_locked()
            if not (reused and exc.retryable):
                raise
            # The pooled connection was stale (peer restarted/closed while
            # idle).  Reconnect once and resend; the peer never answered, so
            # no command can have run twice.
            try:
                sock = self._connect_locked()
                sock.sendall(payload)
                return self._recv_response(sock)
            except BlenderError:
                self._close_locked()
                raise
            except OSError as exc:
                self._close_locked()
                raise BlenderError(
                    f"could not send to the Blender add-on at {self.host}:{self.port}: {exc}",
                    kind="transport",
                ) from exc

    @staticmethod
    def _unwrap(response: dict[str, Any]) -> Any:
        status = response.get("status")
        if status == "success":
            return response.get("result")
        message = response.get("message")
        if not isinstance(message, str) or not message:
            message = f"Blender add-on returned an error response without a message (status={status!r})"
        raise BlenderError(message, kind="addon")

    # -- public API -----------------------------------------------------------

    def send_command(self, command_type: str, params: dict[str, Any] | None = None) -> Any:
        """Send one command and return its ``result`` (or raise ``BlenderError``).

        ``params`` defaults to ``{}``; the wire object is always
        ``{"type": command_type, "params": params}``.
        """
        if not isinstance(command_type, str) or not command_type:
            raise BlenderError("command type must be a non-empty string", kind="protocol")
        body = params if params is not None else {}
        if not isinstance(body, dict):
            raise BlenderError("command params must be a JSON object", kind="protocol")
        try:
            payload = json.dumps({"type": command_type, "params": body}, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise BlenderError(f"cannot encode request for {command_type!r}: {exc}", kind="protocol") from exc
        with self._lock:
            response = self._request_locked(payload)
            return self._unwrap(response)

    def ping(self) -> dict[str, Any]:
        """Liveness check; returns the add-on result (normally ``{"pong": True}``)."""
        result = self.send_command("ping")
        if isinstance(result, dict):
            return result
        if isinstance(result, bool):
            return {"pong": result}
        return {"pong": result is not None}

    def get_addon_info(self) -> dict[str, Any]:
        """Version/capability handshake (``get_addon_info``)."""
        result = self.send_command("get_addon_info")
        if not isinstance(result, dict):
            raise BlenderError("protocol error: get_addon_info returned a non-object result", kind="protocol")
        return result

    def get_scene_info(self) -> dict[str, Any]:
        """Add-on-native scene summary (``get_scene_info``; at most 10 objects)."""
        result = self.send_command("get_scene_info")
        if not isinstance(result, dict):
            raise BlenderError("protocol error: get_scene_info returned a non-object result", kind="protocol")
        return result

    def get_object_info(self, name: str) -> dict[str, Any]:
        """Detailed info for one object (``get_object_info``)."""
        result = self.send_command("get_object_info", {"name": name})
        if not isinstance(result, dict):
            raise BlenderError("protocol error: get_object_info returned a non-object result", kind="protocol")
        return result

    def get_viewport_screenshot(self, max_size: int = 800, filepath: str = "", format: str = "png") -> dict[str, Any]:
        """Ask the add-on to write a viewport screenshot to *filepath* (shared PVC).

        The add-on writes the image itself and answers with metadata (or
        ``{"error": "..."}`` inside a success envelope).
        """
        result = self.send_command(
            "get_viewport_screenshot",
            {"max_size": int(max_size), "filepath": filepath, "format": format},
        )
        if not isinstance(result, dict):
            raise BlenderError(
                "protocol error: get_viewport_screenshot returned a non-object result", kind="protocol"
            )
        return result

    def execute_code(self, code: str) -> dict[str, Any]:
        """Run Python in Blender (``execute_code``); returns ``{"executed", "result"}``."""
        result = self.send_command("execute_code", {"code": code})
        if isinstance(result, dict):
            return result
        if result is None:
            return {"executed": True, "result": ""}
        if isinstance(result, str):
            return {"executed": True, "result": result}
        raise BlenderError("protocol error: execute_code returned an unexpected result", kind="protocol")
