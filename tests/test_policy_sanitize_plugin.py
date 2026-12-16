"""The offline sanitizer runs from a plugin install, with no clone.

A Claude Code plugin install is a copy of this repo (marketplace source "./")
with no `.git`. These tests build that layout in a temp folder, run the
bundled launcher (`scripts/policy_sanitize_cli.py`) as a separate process from
an unrelated working folder, and check that the local-only guarantees still
hold: raw values never reach stdout/stderr or the sanitized output, the map
stays in the user's local data folder, and nothing is written into the plugin
folder.
"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
FIXTURE = Path(__file__).parent / "fixtures" / "policy_export_synthetic.json"
LAUNCHER = "scripts/policy_sanitize_cli.py"
RAW_VALUES = ("10.1.1.11", "10.2.3.0", "203.0.113.7", "portal.acme.example.com",
              "acme", "Acme", "acme_pkg_synthetic")
SUBCOMMANDS = ("sanitize", "render-review", "map-back", "purge")


@pytest.fixture
def plugin(tmp_path):
    """A plugin-shaped copy: manifest, launcher and package, no .git."""
    root = tmp_path / "plugin-cache" / "4tanalyst" / "0.1.0"
    shutil.copytree(ROOT / ".claude-plugin", root / ".claude-plugin")
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(ROOT / LAUNCHER, root / LAUNCHER)
    shutil.copytree(ROOT / "policy_sanitize", root / "policy_sanitize",
                    ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    assert not (root / ".git").exists()
    return root


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / "policy-exports").mkdir(parents=True)
    shutil.copy2(FIXTURE, h / "policy-exports" / "export-1.json")
    (h / ".config" / "4tanalyst").mkdir(parents=True)
    (h / ".config" / "4tanalyst" / "sanitize-terms.txt").write_text("acme\n", encoding="utf-8")
    (h / "project").mkdir()
    return h


def _run(plugin, home, *args):
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    return subprocess.run(
        [sys.executable, "-I", str(plugin / LAUNCHER), *args],
        cwd=home / "project", env=env, capture_output=True, text=True, timeout=60,
        check=False,
    )


def _files(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                  if "__pycache__" not in p.parts)


def test_sanitize_from_plugin_install_keeps_raw_local(plugin, home):
    before = _files(plugin)
    r = _run(plugin, home, "sanitize", "--input", str(home / "policy-exports" / "export-1.json"),
             "--out-dir", str(home / "policy-sanitized"), "--strict")
    assert r.returncode == 0, r.stderr
    assert "verifier: clean" in r.stdout
    assert "map: stored (not shown)" in r.stdout
    for raw in RAW_VALUES:
        assert raw not in r.stdout and raw not in r.stderr
    rid = re.search(r"run-id: ([0-9a-f]{16})", r.stdout).group(1)
    out = home / "policy-sanitized" / f"sanitized-{rid}-1.json"
    text = out.read_text(encoding="utf-8")
    for raw in RAW_VALUES:
        assert raw not in text
    assert (home / ".local" / "share" / "4tanalyst" / "sanitize" / f"{rid}.map.json").is_file()
    # nothing was written into the plugin folder (maps, output or temp files)
    assert _files(plugin) == before


def test_render_review_from_plugin_install(plugin, home):
    rid = "0123456789abcdef"
    out_dir = home / "project" / "output" / "policy-review"
    out_dir.mkdir(parents=True)
    findings = {"run_id": rid, "summary": "One issue.", "scope_limits": [], "findings": [
        {"severity": "High", "rule_seq": 1, "rule_id": 7, "rule_name": "ORG-web-out",
         "title": "Any service to the internet", "why": "Too broad.",
         "fix": "Restrict the service to HTTPS.", "unverified": False}]}
    (out_dir / f"{rid}.findings.json").write_text(json.dumps(findings), encoding="utf-8")
    r = _run(plugin, home, "render-review", "--input",
             f"output/policy-review/{rid}.findings.json", "--out-dir", "output/policy-review")
    assert r.returncode == 0, r.stderr
    assert (out_dir / f"policy-review-{rid}.html").is_file()


def test_map_back_refuses_the_plugin_folder(plugin, home):
    r = _run(plugin, home, "sanitize", "--input", str(home / "policy-exports" / "export-1.json"),
             "--out-dir", str(home / "policy-sanitized"))
    assert r.returncode == 0, r.stderr
    rid = re.search(r"run-id: ([0-9a-f]{16})", r.stdout).group(1)
    src = home / "policy-sanitized" / f"sanitized-{rid}-1.json"
    r = _run(plugin, home, "map-back", "--run-id", rid, "--input", str(src),
             "--output", str(plugin / "mapped" / "real.json"))
    assert r.returncode == 2
    assert "output location not allowed" in r.stderr
    assert not (plugin / "mapped").exists()
    r = _run(plugin, home, "map-back", "--run-id", rid, "--input", str(src),
             "--output", str(home / "policy-mapped" / "real.json"))
    assert r.returncode == 0, r.stderr


def test_launcher_errors_do_not_echo_arguments(plugin, home):
    r = _run(plugin, home, "sanitize", "--input", "/nonexistent/export-10.9.9.9.json",
             "--out-dir", str(home / "policy-sanitized"), "--no-terms")
    assert r.returncode == 2
    assert "10.9.9.9" not in r.stdout + r.stderr


def test_plugin_ships_the_sanitizer():
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    entry = next(p for p in market["plugins"] if p["name"] == "4tanalyst")
    # source "./" copies the repo root, so the package and launcher ship with it
    assert entry["source"] == "./"
    assert (ROOT / LAUNCHER).is_file()
    assert (ROOT / "policy_sanitize" / "__main__.py").is_file()
    manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    for name in ("sanitize-policy", "review-policy"):
        assert f"./.claude/skills/{name}" in manifest["skills"]


def test_skills_use_the_bundled_launcher():
    cmd = '"${CLAUDE_PLUGIN_ROOT}/scripts/policy_sanitize_cli.py"'
    sanitize = (ROOT / ".claude" / "skills" / "sanitize-policy" / "SKILL.md").read_text()
    review = (ROOT / ".claude" / "skills" / "review-policy" / "SKILL.md").read_text()
    for sub in ("sanitize", "map-back", "purge"):
        assert f"python3 {cmd} {sub}" in sanitize, sub
    for sub in ("render-review", "map-back"):
        assert f"python3 {cmd} {sub}" in review, sub
    for text in (sanitize, review):
        # every launcher call is one of the CLI's own subcommands
        for m in re.finditer(r"policy_sanitize_cli\.py\" (\S+)", text):
            assert m.group(1) in SUBCOMMANDS, m.group(0)
