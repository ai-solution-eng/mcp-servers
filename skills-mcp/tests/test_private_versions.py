"""Versioned private-skill store: create vs update, history, stale edits."""

import json

import pytest

from skills_mcp import private


@pytest.fixture(autouse=True)
def _private_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SKILLS_PRIVATE_DIR", str(tmp_path / "private"))
    private._cache.clear()
    yield
    private._cache.clear()


def _index(identity: str, name: str) -> dict:
    path = private.root_for(identity) / ".history" / name / "index.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_create_starts_at_v1_and_read_exposes_the_version() -> None:
    info = private.create("alice", "note", "First description.", "body one")
    assert info["name"] == "note"
    assert info["version"] == "v1"
    assert info["changed"] is True

    current = private.read("alice", "note")
    assert current["version"] == "v1"
    assert current["description"] == "First description."
    assert current["body"].strip() == "body one"
    assert current["sha256"] == info["sha256"]


def test_create_never_overwrites_an_existing_private_skill() -> None:
    private.create("alice", "note", "Original.", "body one")
    with pytest.raises(private.NameExists) as caught:
        private.create("alice", "note", "Different.", "body two")

    assert caught.value.existing["version"] == "v1"
    current = private.read("alice", "note")
    assert current["description"] == "Original."
    assert current["version"] == "v1"


def test_update_appends_a_new_version_and_keeps_the_old_bytes() -> None:
    private.create("alice", "note", "First.", "body one")
    info = private.update("alice", "note", "Second.", "body two", expected_version="v1")
    assert info["version"] == "v2"
    assert info["changed"] is True

    history = private.root_for("alice") / ".history" / "note"
    assert "body one" in (history / "v1.md").read_text(encoding="utf-8")
    assert "body two" in (history / "v2.md").read_text(encoding="utf-8")
    assert (history / "v2.md").read_bytes() == private.skill_path("alice", "note").read_bytes()
    assert [item["version"] for item in _index("alice", "note")["versions"]] == ["v1", "v2"]


def test_stale_update_conflicts_and_leaves_the_active_skill_alone() -> None:
    private.create("alice", "note", "First.", "body one")
    private.update("alice", "note", "Second.", "body two", expected_version="v1")

    with pytest.raises(private.VersionConflict) as caught:
        private.update("alice", "note", "Stale draft.", "stale body", expected_version="v1")

    assert caught.value.existing["version"] == "v2"
    current = private.read("alice", "note")
    assert current["description"] == "Second."
    assert current["version"] == "v2"


def test_update_of_a_missing_skill_raises_skill_missing() -> None:
    with pytest.raises(private.SkillMissing):
        private.update("alice", "note", "d", "b", expected_version="v1")


def test_update_with_identical_content_is_a_noop() -> None:
    private.create("alice", "note", "First.", "body one")
    info = private.update("alice", "note", "First.", "body one", expected_version="v1")
    assert info["version"] == "v1"
    assert info["changed"] is False
    assert len(_index("alice", "note")["versions"]) == 1


def test_a_pre_version_skill_is_adopted_as_v1_on_first_read() -> None:
    directory = private.root_for("alice") / "legacy"
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text(
        '---\nname: "legacy"\ndescription: "Old skill."\n---\n\nold body\n', encoding="utf-8"
    )

    current = private.read("alice", "legacy")
    assert current["version"] == "v1"
    assert current["body"].strip() == "old body"
    assert _index("alice", "legacy")["current"] == "v1"


def test_an_edit_outside_the_writer_becomes_a_new_version() -> None:
    private.create("alice", "note", "First.", "body one")
    private.skill_path("alice", "note").write_text(
        '---\nname: "note"\ndescription: "Hand edit."\n---\n\nhand edited\n', encoding="utf-8"
    )

    current = private.read("alice", "note")
    assert current["version"] == "v2"
    assert current["description"] == "Hand edit."
    index = _index("alice", "note")
    assert [item["version"] for item in index["versions"]] == ["v1", "v2"]
    assert "body one" in (private.root_for("alice") / ".history" / "note" / "v1.md").read_text(
        encoding="utf-8"
    )


def test_old_versions_are_pruned_but_the_current_one_is_kept(monkeypatch) -> None:
    monkeypatch.setattr(private, "MAX_VERSIONS", 3)
    private.create("alice", "note", "d", "body 1")
    for number in range(2, 6):
        private.update(
            "alice", "note", "d", f"body {number}", expected_version=f"v{number - 1}"
        )

    index = _index("alice", "note")
    assert [item["version"] for item in index["versions"]] == ["v3", "v4", "v5"]
    history = private.root_for("alice") / ".history" / "note"
    assert not (history / "v1.md").exists()
    assert not (history / "v2.md").exists()
    assert (history / "v5.md").exists()
    assert private.read("alice", "note")["body"].strip() == "body 5"


def test_delete_removes_the_skill_and_its_history() -> None:
    private.create("alice", "note", "First.", "body one")
    assert private.delete("alice", "note") is True
    assert private.read("alice", "note") is None
    assert not (private.root_for("alice") / ".history" / "note").exists()


def test_history_directory_is_invisible_to_the_loader() -> None:
    private.create("alice", "note", "First.", "body one")
    private.update("alice", "note", "Second.", "body two", expected_version="v1")
    skills, warnings = private.load("alice")
    assert [skill.name for skill in skills] == ["note"]
    assert warnings == ()
