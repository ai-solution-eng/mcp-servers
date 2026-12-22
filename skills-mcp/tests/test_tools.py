"""Unit tests for the MCP tools.

The tools are plain async functions (the SDK decorator returns the function),
so they are called directly with asyncio.run: no server, no HTTP, no MCP
handshake. State is injected per test via server.set_state().
"""

import asyncio
import base64
import inspect
import json
from pathlib import Path

import pytest

from skills_mcp import server
from skills_mcp.catalog import Catalog


def run(coro):
    return asyncio.run(coro)


def write_skill(
    root: Path,
    folder: str,
    *,
    description: str = "Use when testing.",
    body: str = "Do the thing.",
    files: dict[str, bytes | str] | None = None,
) -> Path:
    directory = root / "skills" / folder
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "SKILL.md").write_text(
        f"---\nname: {folder}\ndescription: {description}\n---\n\n{body}\n",
        encoding="utf-8",
    )
    for rel, content in (files or {}).items():
        target = directory / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return directory


def use(tmp_path: Path) -> None:
    """Point the server at this test's tree."""
    server.set_state(server.load_state(tmp_path, server.Source(origin="test", ref="deadbeef")))


def as_caller(name: str) -> None:
    """Make the next tool call resolve to this name."""
    from mcp_auth import CALLER_CONTEXT, Caller

    CALLER_CONTEXT.set(Caller(key_fp="sha256:abc123def456", client="test", name=name))


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    from mcp_auth import CALLER_CONTEXT
    from skills_mcp import private

    monkeypatch.setenv("SKILLS_SOURCE_PATHS", "skills")
    monkeypatch.delenv("SKILLS_SOURCE_DIR", raising=False)
    monkeypatch.setenv("SKILLS_PRIVATE_DIR", str(tmp_path / "private"))
    token = CALLER_CONTEXT.set(None)
    private._cache.clear()
    yield
    CALLER_CONTEXT.reset(token)
    private._cache.clear()
    server.set_state(server.State(catalog=Catalog(), source=server.Source(origin="test")))


# list_skills


def test_list_skills_returns_the_catalogue(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", description="First skill.")
    write_skill(tmp_path, "beta", description="Second skill.", files={"run.py": "print(1)"})
    use(tmp_path)

    payload = json.loads(run(server.list_skills()))
    assert payload["count"] == 2
    assert [row["name"] for row in payload["skills"]] == ["alpha", "beta"]
    assert payload["source"]["origin"] == "test"
    assert payload["source"]["ref"] == "deadbeef"


def test_list_skills_never_ships_bodies(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", body="SECRET INSTRUCTIONS")
    use(tmp_path)

    payload = json.loads(run(server.list_skills()))
    assert set(payload["skills"][0]) == {"name", "description", "has_files", "tier"}
    assert "SECRET INSTRUCTIONS" not in json.dumps(payload)


def test_list_skills_has_files_flag(tmp_path: Path) -> None:
    write_skill(tmp_path, "bare")
    write_skill(tmp_path, "loaded", files={"scripts/run.py": "print(1)"})
    use(tmp_path)

    rows = {row["name"]: row for row in json.loads(run(server.list_skills()))["skills"]}
    assert rows["bare"]["has_files"] is False
    assert rows["loaded"]["has_files"] is True


# get_skill


def test_get_skill_returns_body_files_and_related(tmp_path: Path) -> None:
    write_skill(tmp_path, "beta", description="The beta skill.")
    write_skill(
        tmp_path,
        "alpha",
        description="The alpha skill.",
        body="Start with beta, then stop.",
        files={"scripts/run.py": "print(1)"},
    )
    use(tmp_path)

    payload = json.loads(run(server.get_skill("alpha")))
    assert payload["name"] == "alpha"
    assert payload["description"] == "The alpha skill."
    assert payload["body"] == "Start with beta, then stop."
    assert payload["files"] == ["scripts/run.py"]
    assert payload["related"] == ["beta"]
    assert payload["base_uri"] == "skill://alpha/"


def test_get_skill_related_omits_unresolved_names(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", body="See fleet-drift and ptc-team-runtime. Also beta.")
    write_skill(tmp_path, "beta")
    use(tmp_path)

    payload = json.loads(run(server.get_skill("alpha")))
    assert payload["related"] == ["beta"]


def test_get_skill_unknown_name_lists_valid_ones(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)

    payload = json.loads(run(server.get_skill("does-not-exist")))
    assert "error" in payload
    assert payload["valid_names"] == ["alpha"]


# get_skill_file


def test_get_skill_file_returns_text(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"scripts/run.py": "print('hi')\n"})
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", "scripts/run.py")))
    assert payload["encoding"] == "utf8"
    assert payload["content"] == "print('hi')\n"
    assert payload["bytes"] == len("print('hi')\n")


def test_get_skill_file_returns_base64_for_binary(tmp_path: Path) -> None:
    blob = b"\x89PNG\r\n\x1a\n\x00\xff"
    write_skill(tmp_path, "alpha", files={"assets/logo.png": blob})
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", "assets/logo.png")))
    assert payload["encoding"] == "base64"
    assert base64.b64decode(payload["content"]) == blob


@pytest.mark.parametrize(
    "bad_path",
    ["../secret.txt", "../../etc/passwd", "scripts/../../secret.txt", "/etc/passwd", "C:/windows/system.ini"],
)
def test_get_skill_file_refuses_escapes(tmp_path: Path, bad_path: str) -> None:
    write_skill(tmp_path, "alpha")
    (tmp_path / "secret.txt").write_text("TOP SECRET", encoding="utf-8")
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", bad_path)))
    assert "error" in payload
    assert "TOP SECRET" not in json.dumps(payload)


def test_get_skill_file_refuses_symlink_escape(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    outside = tmp_path / "outside.txt"
    outside.write_text("TOP SECRET", encoding="utf-8")
    (tmp_path / "skills" / "alpha" / "link.txt").symlink_to(outside)
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", "link.txt")))
    assert "error" in payload
    assert "TOP SECRET" not in json.dumps(payload)


def test_get_skill_file_missing_lists_available_files(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"scripts/run.py": "print(1)"})
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", "scripts/nope.py")))
    assert "error" in payload
    assert payload["files"] == ["scripts/run.py"]


def test_get_skill_file_refuses_backups(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"SKILL.md.bak-2026-10-01": "old instructions"})
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", "SKILL.md.bak-2026-10-01")))
    assert "error" in payload


def test_get_skill_file_refuses_oversized_files(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", files={"big.bin": b"x" * (server.MAX_FILE_BYTES + 1)})
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("alpha", "big.bin")))
    assert "error" in payload
    assert "cap" in payload["error"]


def test_get_skill_file_unknown_skill(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)

    payload = json.loads(run(server.get_skill_file("nope", "a.txt")))
    assert "error" in payload
    assert payload["valid_names"] == ["alpha"]


# registration


def test_exactly_five_tools_are_exposed() -> None:
    tools = [
        server.list_skills,
        server.get_skill,
        server.get_skill_file,
        server.create_private_skill,
        server.update_private_skill,
    ]
    assert len(tools) == 5
    for tool in tools:
        assert inspect.iscoroutinefunction(tool), f"{tool.__name__} is not an async tool"


def test_server_instructions_carry_the_workflow() -> None:
    text = server.mcp.instructions or ""
    for phrase in (
        "list_skills",
        "get_skill",
        "create_private_skill",
        "update_private_skill",
        "named identity",
        "no delete tool",
    ):
        assert phrase in text


def test_tools_never_raise_on_an_empty_catalogue() -> None:
    server.set_state(server.State(catalog=Catalog(), source=server.Source(origin="none")))
    assert json.loads(run(server.list_skills()))["count"] == 0
    assert "error" in json.loads(run(server.get_skill("alpha")))
    assert "error" in json.loads(run(server.get_skill_file("alpha", "x")))


# ---------------------------------------------------------------- tiers + ambiguity


def test_list_skills_carries_a_tier_and_no_id(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    rows = json.loads(run(server.list_skills()))["skills"]
    assert rows[0]["tier"] == "team"
    assert "id" not in rows[0]


def test_get_skill_accepts_a_tier(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", body="the body")
    use(tmp_path)
    payload = json.loads(run(server.get_skill("alpha", tier="team")))
    assert payload["tier"] == "team"
    assert "id" not in payload
    assert payload["body"].strip() == "the body"


def test_a_private_copy_makes_the_name_ambiguous(tmp_path: Path, monkeypatch) -> None:
    """The same name in two tiers is not an error: the caller gets both and
    picks by description, then fetches with name + tier."""
    from skills_mcp import private

    from mcp_auth import CALLER_CONTEXT, Caller

    monkeypatch.setenv("SKILLS_PRIVATE_DIR", str(tmp_path / "private"))
    write_skill(tmp_path, "triage", body="team body")
    use(tmp_path)
    private.save("alice", "triage", "MY private triage variant.", "private body",
                 forbidden=set())
    CALLER_CONTEXT.set(Caller(key_fp="sha256:abc123def456", client="test", name="alice"))

    payload = json.loads(run(server.get_skill("triage")))
    assert payload["ambiguous"] is True
    assert {c["tier"] for c in payload["candidates"]} == {"team", "private"}
    assert all("id" not in c for c in payload["candidates"])
    assert "tier" in payload["hint"]

    mine = json.loads(run(server.get_skill("triage", tier="private")))
    assert mine["description"] == "MY private triage variant."
    assert mine["tier"] == "private"

    team = json.loads(run(server.get_skill("triage", tier="team")))
    assert team["body"] == "team body"
    assert team["tier"] == "team"


def test_another_persons_private_skill_is_invisible(tmp_path: Path, monkeypatch) -> None:
    from skills_mcp import private

    from mcp_auth import CALLER_CONTEXT, Caller

    monkeypatch.setenv("SKILLS_PRIVATE_DIR", str(tmp_path / "private"))
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    private.save("bob", "secret-note", "bob only", "body", forbidden=set())
    CALLER_CONTEXT.set(Caller(key_fp="sha256:abc123def456", client="test", name="alice"))

    payload = json.loads(run(server.get_skill("secret-note", tier="private")))
    assert "error" in payload
    CALLER_CONTEXT.set(None)


def test_an_unknown_tier_is_refused(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    payload = json.loads(run(server.get_skill("alpha", tier="github")))
    assert "tier must be 'team' or 'private'" in payload["error"]

    file_payload = json.loads(run(server.get_skill_file("alpha", "x", tier="github")))
    assert "tier must be 'team' or 'private'" in file_payload["error"]


def test_a_wrong_tier_suggests_the_other_tier(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    payload = json.loads(run(server.get_skill("alpha", tier="private")))
    assert "unknown private skill" in payload["error"]
    assert "tier='team'" in payload["hint"]


def test_get_skill_file_asks_for_a_tier_when_ambiguous(tmp_path: Path, monkeypatch) -> None:
    from skills_mcp import private

    from mcp_auth import CALLER_CONTEXT, Caller

    monkeypatch.setenv("SKILLS_PRIVATE_DIR", str(tmp_path / "private"))
    write_skill(tmp_path, "triage", files={"run.py": "print(1)"})
    use(tmp_path)
    private.save("alice", "triage", "mine", "body", forbidden=set())
    CALLER_CONTEXT.set(Caller(key_fp="sha256:abc123def456", client="test", name="alice"))

    payload = json.loads(run(server.get_skill_file("triage", "run.py")))
    assert "error" in payload and "candidates" in payload
    assert {c["tier"] for c in payload["candidates"]} == {"team", "private"}

    ok = json.loads(run(server.get_skill_file("triage", "run.py", tier="team")))
    assert ok["content"] == "print(1)"
    assert ok["tier"] == "team"
    assert "id" not in ok


# ---------------------------------------------------------------- private write tools


def test_private_write_tools_refuse_an_anonymous_caller(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)

    for call in (
        server.create_private_skill("note", "A note.", "body"),
        server.update_private_skill("note", "A note.", "body", "v1"),
    ):
        payload = json.loads(run(call))
        assert payload["error"] == "this tool needs a named identity, but the caller is anonymous"
        assert "personal API key" in payload["hint"]


def test_create_private_skill_starts_at_v1(tmp_path: Path) -> None:
    from skills_mcp import private

    write_skill(tmp_path, "alpha")
    use(tmp_path)
    as_caller("alice")

    payload = json.loads(run(server.create_private_skill("note", "A note.", "body one")))
    assert "id" not in payload
    assert payload["name"] == "note"
    assert payload["version"] == "v1"
    assert payload["changed"] is True
    assert payload["tier"] == "private"
    assert payload["sha256"] == private.read("alice", "note")["sha256"]

    got = json.loads(run(server.get_skill("note", tier="private")))
    assert "id" not in got
    assert got["version"] == "v1"
    assert got["tier"] == "private"
    assert got["body"] == "body one"


def test_create_refuses_an_existing_private_name(tmp_path: Path) -> None:
    from skills_mcp import private

    write_skill(tmp_path, "alpha")
    use(tmp_path)
    as_caller("alice")
    run(server.create_private_skill("note", "Original.", "body one"))

    payload = json.loads(run(server.create_private_skill("note", "Different.", "body two")))
    assert "error" in payload
    assert "id" not in payload["existing"]
    assert payload["existing"]["name"] == "note"
    assert payload["existing"]["description"] == "Original."
    assert payload["existing"]["version"] == "v1"
    assert "update_private_skill" in payload["hint"]
    assert private.read("alice", "note")["description"] == "Original."


def test_create_does_not_judge_similar_descriptions(tmp_path: Path) -> None:
    """Whether two skills do the same job is the agent's call (it has
    list_skills); the server only enforces the exact name."""
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    as_caller("alice")
    run(server.create_private_skill("hpe-slides", "Use when making HPE slides.", "one"))

    created = json.loads(
        run(server.create_private_skill("hpe-slide-deck", "Use when making HPE slide decks.", "two"))
    )
    assert created["version"] == "v1"
    assert created["name"] == "hpe-slide-deck"


def test_create_allows_a_team_name_and_notes_both_copies(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", description="Team alpha.")
    use(tmp_path)
    as_caller("alice")

    payload = json.loads(run(server.create_private_skill("alpha", "My alpha.", "mine")))
    assert payload["version"] == "v1"
    assert "id" not in payload["team_copy"]
    assert payload["team_copy"]["name"] == "alpha"
    assert payload["team_copy"]["tier"] == "team"
    assert payload["team_copy"]["description"] == "Team alpha."

    rows = {(row["tier"], row["name"]): row for row in json.loads(run(server.list_skills()))["skills"]}
    assert rows[("team", "alpha")]["tier"] == "team"
    assert "version" not in rows[("team", "alpha")]
    assert rows[("private", "alpha")]["tier"] == "private"
    assert rows[("private", "alpha")]["version"] == "v1"

    ambiguous = json.loads(run(server.get_skill("alpha")))
    assert {c["tier"] for c in ambiguous["candidates"]} == {"team", "private"}
    assert json.loads(run(server.get_skill("alpha", tier="team")))["description"] == "Team alpha."
    assert json.loads(run(server.get_skill("alpha", tier="private")))["description"] == "My alpha."


def test_update_private_skill_requires_the_current_version(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    as_caller("alice")
    run(server.create_private_skill("note", "First.", "body one"))

    updated = json.loads(run(server.update_private_skill("note", "Second.", "body two", "v1")))
    assert updated["version"] == "v2"
    assert updated["changed"] is True

    stale = json.loads(run(server.update_private_skill("note", "Stale.", "stale body", "v1")))
    assert "error" in stale
    assert stale["current_version"] == "v2"
    assert "get_skill" in stale["hint"]

    got = json.loads(run(server.get_skill("note", tier="private")))
    assert got["version"] == "v2"
    assert got["body"] == "body two"

    retried = json.loads(run(server.update_private_skill("note", "Third.", "body three", "v2")))
    assert retried["version"] == "v3"


def test_update_with_identical_content_is_a_noop(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    as_caller("alice")
    run(server.create_private_skill("note", "Same.", "body"))

    same = json.loads(run(server.update_private_skill("note", "Same.", "body", "v1")))
    assert same["changed"] is False
    assert same["version"] == "v1"
    assert "no new version" in same["note"]


def test_update_missing_private_skill_points_to_create(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", description="Team alpha.")
    use(tmp_path)
    as_caller("alice")

    payload = json.loads(run(server.update_private_skill("alpha", "Mine.", "body", "v1")))
    assert "error" in payload
    assert "create_private_skill" in payload["hint"]
    assert "team skill" in payload["hint"]


def test_update_never_changes_the_team_copy(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha", description="Team alpha.", body="team body")
    use(tmp_path)
    as_caller("alice")
    run(server.create_private_skill("alpha", "My alpha.", "private body"))

    updated = json.loads(
        run(server.update_private_skill("alpha", "My alpha v2.", "private body two", "v1"))
    )
    assert updated["version"] == "v2"
    team = json.loads(run(server.get_skill("alpha", tier="team")))
    assert team["body"] == "team body"
    assert team["description"] == "Team alpha."


def test_get_skill_version_is_only_on_private_skills(tmp_path: Path) -> None:
    write_skill(tmp_path, "alpha")
    use(tmp_path)
    as_caller("alice")

    team = json.loads(run(server.get_skill("alpha")))
    assert team["tier"] == "team"
    assert "version" not in team

    run(server.create_private_skill("note", "A note.", "body"))
    own = json.loads(run(server.get_skill("note", tier="private")))
    assert own["tier"] == "private"
    assert own["version"] == "v1"
    assert own["sha256"]
