"""BlenderMCP — a fleet-native, headless Blender MCP server.

Two containers in one pod: this MCP server (streamable-HTTP + SSE at /mcp,
API-key auth, health, opt-in metrics) talks raw JSON-over-TCP to the upstream
Blender add-on (``mcp-for-blender`` 2.6.6) on loopback port 9876 inside the
Blender sidecar container.  Scenes, renders, temp files and the hash-chained
audit trail live on the shared ``/data`` volume.
"""

__version__ = "0.2.0"

__all__ = ["__version__"]
