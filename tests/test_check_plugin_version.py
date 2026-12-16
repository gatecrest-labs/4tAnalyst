"""Tests for scripts/check_plugin_version.py, run against throwaway git repos."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_plugin_version.py"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _manifest(version: str, description: str = "test plugin") -> str:
    return json.dumps({"name": "4tanalyst", "version": version, "description": description})


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q", "-b", "development")
    _git(r, "config", "user.email", "ci@example.com")
    _git(r, "config", "user.name", "CI")
    _git(r, "config", "commit.gpgsign", "false")
    _write(r, ".claude-plugin/plugin.json", _manifest("0.2.0"))
    _write(r, ".claude/skills/analyze-request/SKILL.md", "v1\n")
    _write(r, "policy_sanitize/store.py", "x = 1\n")
    _write(r, "scripts/policy_sanitize_cli.py", "print()\n")
    _write(r, "planner/engine.py", "y = 1\n")
    _write(r, "docs/usage.md", "docs\n")
    _commit(r, "base")
    _git(r, "checkout", "-q", "-b", "feature")
    return r


def _run(repo: Path, base: str = "development") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--base", base, "--head", "HEAD"],
        cwd=repo, capture_output=True, text=True,
    )


@pytest.mark.parametrize("rel", [
    ".claude/skills/analyze-request/SKILL.md",
    "policy_sanitize/store.py",
    "scripts/policy_sanitize_cli.py",
    "scripts/render_report.py",
])
def test_plugin_file_without_bump_fails(repo: Path, rel: str) -> None:
    _write(repo, rel, "changed\n")
    _commit(repo, "change plugin file")
    result = _run(repo)
    assert result.returncode == 1
    assert rel in result.stderr
    assert "0.2.0 -> 0.2.1" in result.stderr


def test_plugin_file_with_bump_passes(repo: Path) -> None:
    _write(repo, ".claude/skills/analyze-request/SKILL.md", "v2\n")
    _write(repo, ".claude-plugin/plugin.json", _manifest("0.2.1"))
    _commit(repo, "change skill and bump")
    result = _run(repo)
    assert result.returncode == 0, result.stderr
    assert "0.2.0 to 0.2.1" in result.stdout


def test_bump_in_a_later_commit_counts(repo: Path) -> None:
    _write(repo, "policy_sanitize/store.py", "x = 2\n")
    _commit(repo, "change")
    _write(repo, ".claude-plugin/plugin.json", _manifest("0.3.0"))
    _commit(repo, "bump")
    assert _run(repo).returncode == 0


def test_non_plugin_files_need_no_bump(repo: Path) -> None:
    _write(repo, "planner/engine.py", "y = 2\n")
    _write(repo, "docs/usage.md", "more docs\n")
    _commit(repo, "server and docs only")
    result = _run(repo)
    assert result.returncode == 0
    assert "No plugin files changed" in result.stdout


def test_manifest_edit_without_bump_fails(repo: Path) -> None:
    _write(repo, ".claude-plugin/plugin.json", _manifest("0.2.0", "new description"))
    _commit(repo, "edit manifest")
    assert _run(repo).returncode == 1


def test_version_going_down_fails(repo: Path) -> None:
    _write(repo, ".claude/skills/analyze-request/SKILL.md", "v2\n")
    _write(repo, ".claude-plugin/plugin.json", _manifest("0.1.9"))
    _commit(repo, "downgrade")
    result = _run(repo)
    assert result.returncode == 1
    assert "went down" in result.stderr


def test_base_moving_ahead_is_measured_from_the_merge_base(repo: Path) -> None:
    # development gets its own bump after the branch starts; the feature
    # branch's bump is still measured from where it branched off.
    _write(repo, ".claude/skills/analyze-request/SKILL.md", "v2\n")
    _write(repo, ".claude-plugin/plugin.json", _manifest("0.2.1"))
    _commit(repo, "feature bump")
    _git(repo, "checkout", "-q", "development")
    _write(repo, "docs/usage.md", "unrelated\n")
    _commit(repo, "docs on development")
    _git(repo, "checkout", "-q", "feature")
    assert _run(repo).returncode == 0


def test_bad_version_is_a_usage_error(repo: Path) -> None:
    _write(repo, ".claude/skills/analyze-request/SKILL.md", "v2\n")
    _write(repo, ".claude-plugin/plugin.json", _manifest("next"))
    _commit(repo, "bad version")
    result = _run(repo)
    assert result.returncode == 2
    assert "not a version" in result.stderr


def test_unknown_base_is_a_usage_error(repo: Path) -> None:
    assert _run(repo, base="no-such-branch").returncode == 2


def test_version_ordering() -> None:
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import check_plugin_version as cpv
    finally:
        sys.path.pop(0)
    order = ["0.9.9", "0.10.0", "1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.0.1"]
    keys = [cpv.parse_version(v) for v in order]
    assert keys == sorted(keys)
    assert cpv.parse_version("1.0.0+build.5") == cpv.parse_version("1.0.0")


def test_file_list_matches_what_the_plugin_uses() -> None:
    # Every script a skill runs through ${CLAUDE_PLUGIN_ROOT} must be covered.
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import check_plugin_version as cpv
    finally:
        sys.path.pop(0)
    import re

    used = set()
    for skill in (ROOT / ".claude" / "skills").rglob("*.md"):
        used.update(re.findall(r"CLAUDE_PLUGIN_ROOT\}?/([A-Za-z0-9_./-]+)", skill.read_text(encoding="utf-8")))
    assert used, "expected skills to reference plugin scripts"
    for rel in used:
        assert cpv.is_plugin_path(rel), f"{rel} is used by a skill but not covered by the check"
    assert (ROOT / ".claude-plugin" / "plugin.json").is_file()
