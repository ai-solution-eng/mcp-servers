"""Signed file-download links: manifest, token, endpoint, drift."""

import asyncio
import hashlib
import json
import time
from pathlib import Path

import pytest
from starlette.requests import Request

from skills_mcp import delivery, prefs, server
from skills_mcp.catalog import Catalog, Skill


def run(coro):
    return asyncio.run(coro)


def write_skill(root: Path, folder: str, *, files: dict[str, str | bytes] | None = None) -> None:
    directory = root / "skills" / folder
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "SKILL.md").write_text(
        f"---\nname: {folder}\ndescription: Use when testing {folder}.\n---\n\nDo it.\n",
        encoding="utf-8",
    )
    for rel, content in (files or {}).items():
        target = directory / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")


def use(tmp_path: Path) -> None:
    server.set_state(server.load_state(tmp_path, server.Source(origin="test", ref="deadbeef")))


def get_payload(name: str, **kwargs) -> dict:
    return json.loads(run(server.get_skill(name, **kwargs)))


def download(token: str):
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": f"/files/{token}",
            "headers": [],
            "query_string": b"",
            "path_params": {"token": token},
        },
        receive,
    )
    return run(server._download_file(request))


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv("SKILLS_SOURCE_PATHS", "skills")
    monkeypatch.setenv("SKILLS_PRIVATE_DIR", str(tmp_path / "private"))
    monkeypatch.setenv("SKILLS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SKILLS_PUBLIC_URL", "https://skills.example")
    monkeypatch.delenv("SKILLS_DOWNLOAD_SECRET", raising=False)
    monkeypatch.delenv("MCP_HOSTNAME", raising=False)
    server.set_state(server.State(catalog=Catalog(), source=server.Source(origin="test")))
    yield
    server.set_state(server.State(catalog=Catalog(), source=server.Source(origin="test")))


def test_get_skill_exposes_signed_download_links(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"scripts/check.py": "print('ok')\n", "reference.md": "# Ref\n"})
    use(tmp_path)

    payload = get_payload("alpha")
    by_path = {entry["path"]: entry for entry in payload["downloads"]}
    assert set(by_path) == {"scripts/check.py", "reference.md"}
    entry = by_path["scripts/check.py"]
    assert entry["bytes"] == len("print('ok')\n")
    assert entry["sha256"] == hashlib.sha256(b"print('ok')\n").hexdigest()
    assert entry["url"].startswith("https://skills.example/files/")
    assert entry["expires_at"].endswith("Z")
    assert entry["local_path"] == ".skills/alpha/scripts/check.py"
    assert entry["source"]["origin"] == "test"
    assert entry["source"]["ref"] == "deadbeef"

    token = entry["url"].rsplit("/", 1)[1]
    claims = delivery.verify_token(token)
    assert claims["kind"] == "file"
    assert claims["tier"] == "team"
    assert claims["skill"] == "alpha"
    assert claims["path"] == "scripts/check.py"
    assert claims["sha256"] == entry["sha256"]

    assert payload["provenance"]["local_path"] == ".skills/alpha/.source.json"
    assert payload["provenance"]["source"]["ref"] == "deadbeef"


def test_download_endpoint_serves_the_file_and_hash(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"scripts/check.py": "print('ok')\n"})
    use(tmp_path)
    entry = get_payload("alpha")["downloads"][0]
    token = entry["url"].rsplit("/", 1)[1]

    response = download(token)
    assert response.status_code == 200
    assert response.body == b"print('ok')\n"
    assert response.headers["x-content-sha256"] == entry["sha256"]
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"] == 'attachment; filename="check.py"'
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_provenance_manifest_is_downloadable_and_matches(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"run.py": "print(1)", "reference.md": "# Ref\n"})
    use(tmp_path)
    payload = get_payload("alpha")
    entry = payload["provenance"]
    token = entry["url"].rsplit("/", 1)[1]

    response = download(token)
    assert response.status_code == 200
    assert response.media_type == "application/json"
    assert response.headers["content-disposition"] == 'attachment; filename=".source.json"'
    assert response.headers["x-content-sha256"] == entry["sha256"]
    assert hashlib.sha256(response.body).hexdigest() == entry["sha256"]

    doc = json.loads(response.body)
    assert doc["skill"] == "alpha"
    assert doc["tier"] == "team"
    assert doc["local_root"] == ".skills/alpha"
    assert doc["source"]["ref"] == "deadbeef"
    assert doc["fetched_at"].endswith("Z")
    assert {item["path"] for item in doc["files"]} == {"run.py", "reference.md"}
    for item in doc["files"]:
        assert item["local_path"] == f".skills/alpha/{item['path']}"
        assert item["sha256"]


def test_tampered_and_expired_links_are_refused(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"run.py": "print(1)"})
    use(tmp_path)
    entry = get_payload("alpha")["downloads"][0]
    token = entry["url"].rsplit("/", 1)[1]

    body, signature = token.rsplit(".", 1)
    tampered = body + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
    assert download(tampered).status_code == 401
    claims = delivery.verify_token(token)
    expired = delivery.make_token(claims, expires_at=int(time.time()) - 1)
    assert download(expired).status_code == 401


def test_file_changed_after_manifest_returns_409(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"run.py": "print(1)"})
    use(tmp_path)
    old_payload = get_payload("alpha")
    old = old_payload["downloads"][0]
    old_token = old["url"].rsplit("/", 1)[1]
    old_provenance_token = old_payload["provenance"]["url"].rsplit("/", 1)[1]

    (tmp_path / "skills" / "alpha" / "run.py").write_text("print(2)", encoding="utf-8")
    changed = download(old_token)
    assert changed.status_code == 409
    assert b"print(1)" not in changed.body
    assert b"print(2)" not in changed.body
    assert download(old_provenance_token).status_code == 409

    new = get_payload("alpha")["downloads"][0]
    fresh = download(new["url"].rsplit("/", 1)[1])
    assert fresh.status_code == 200
    assert fresh.body == b"print(2)"
    assert new["sha256"] != old["sha256"]


def test_a_link_stops_working_when_its_owner_disables_the_skill(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"run.py": "print(1)"})
    use(tmp_path)
    skill = server.current_state().catalog.get("alpha")
    entry = delivery.build(skill, "alice", {})[0][0]
    token = entry["url"].rsplit("/", 1)[1]

    prefs.set_disabled("alice", "github:alpha", True)
    assert download(token).status_code == 404


def test_private_skills_do_not_get_download_links(tmp_path: Path) -> None:
    directory = tmp_path / "private-skill"
    directory.mkdir()
    skill = Skill(
        name="mine",
        description="Private.",
        body="Do it.",
        directory=directory,
        source_path="private",
        files=("helper.py",),
    )
    assert delivery.build(skill, "alice", {}) == ([], None)
