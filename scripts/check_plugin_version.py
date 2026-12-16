#!/usr/bin/env python3
"""Fail when files that ship in the Claude Code plugin change without a version bump.

Claude Code only offers an update to existing installs when the "version" in
.claude-plugin/plugin.json goes up. A change to a skill or a bundled script
with the same version number never reaches anyone who already installed the
plugin. This check compares the pull request against its base and exits 1
when a plugin file changed but the version did not go up.

Usage (CI passes the pull request's base commit):
    python3 scripts/check_plugin_version.py --base <base-ref> [--head HEAD]

Stdlib only. Exit codes: 0 pass, 1 version bump needed, 2 usage or git error.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys

MANIFEST = ".claude-plugin/plugin.json"

# Files a plugin install actually uses. Server packages, tests, evals and docs
# are left out: they don't change what an installed plugin does.
PLUGIN_PREFIXES = (
    ".claude/skills/",
    "policy_sanitize/",
)
PLUGIN_FILES = (
    MANIFEST,
    "scripts/policy_sanitize_cli.py",
    "scripts/render_report.py",
)

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


class CheckError(Exception):
    """A problem running the check itself (exit 2)."""


def _git(*args: str) -> str:
    try:
        out = subprocess.run(
            ["git", *args], check=True, capture_output=True, text=True
        )
    except FileNotFoundError as exc:
        raise CheckError("git is not installed") from exc
    except subprocess.CalledProcessError as exc:
        raise CheckError(f"git {args[0]} failed: {exc.stderr.strip()}") from exc
    return out.stdout


def is_plugin_path(path: str) -> bool:
    if "__pycache__/" in path or path.endswith(".pyc"):
        return False
    return path in PLUGIN_FILES or path.startswith(PLUGIN_PREFIXES)


def parse_version(text: str) -> tuple:
    """Return a sortable key for a semantic version like 1.2.3 or 1.2.3-rc.1."""
    m = _VERSION_RE.match(text.strip())
    if not m:
        raise CheckError(f"plugin version {text!r} is not a version like 1.2.3")
    major, minor, patch, pre = m.groups()
    # A release sorts above any of its pre-releases (1.0.0-rc.1 < 1.0.0).
    pre_key: tuple = (1,) if pre is None else (0, *(
        (0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")
    ))
    return (int(major), int(minor), int(patch), pre_key)


def manifest_version(ref: str) -> str | None:
    """The plugin version at a commit, or None if the manifest didn't exist."""
    try:
        raw = subprocess.run(
            ["git", "show", f"{ref}:{MANIFEST}"],
            check=True, capture_output=True, text=True,
        ).stdout
    except subprocess.CalledProcessError:
        return None
    try:
        version = json.loads(raw).get("version")
    except json.JSONDecodeError as exc:
        raise CheckError(f"{MANIFEST} at {ref} is not valid JSON") from exc
    if not isinstance(version, str):
        raise CheckError(f"{MANIFEST} at {ref} has no \"version\" string")
    return version


def check(base: str, head: str) -> tuple[int, list[str]]:
    merge_base = _git("merge-base", base, head).strip()
    changed = [
        p for p in _git("diff", "--name-only", merge_base, head).splitlines() if p
    ]
    plugin_changed = sorted(p for p in changed if is_plugin_path(p))
    if not plugin_changed:
        return 0, ["No plugin files changed; no version bump needed."]

    old = manifest_version(merge_base)
    new = manifest_version(head)
    if new is None:
        raise CheckError(f"{MANIFEST} is missing")
    if old is None:
        return 0, [f"{MANIFEST} is new (version {new})."]

    if parse_version(new) > parse_version(old):
        return 0, [f"Plugin version raised from {old} to {new}."]

    lines = [
        f"These plugin files changed, but the version in {MANIFEST} is still {new}:",
        *(f"  - {p}" for p in plugin_changed),
        "",
        "Existing installs only get an update when the version goes up.",
        f"Raise \"version\" in {MANIFEST} (for example {old} -> {_suggest(old)})",
        "and add the change to Changelog.md.",
    ]
    if parse_version(new) < parse_version(old):
        lines.insert(0, f"The version went down, from {old} to {new}.")
    return 1, lines


def _suggest(version: str) -> str:
    m = _VERSION_RE.match(version.strip())
    if not m:
        return "a higher version"
    major, minor, patch = (int(x) for x in m.groups()[:3])
    return f"{major}.{minor}.{patch + 1}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="base commit or branch")
    parser.add_argument("--head", default="HEAD", help="head commit (default HEAD)")
    args = parser.parse_args(argv)
    try:
        code, lines = check(args.base, args.head)
    except CheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stream = sys.stdout if code == 0 else sys.stderr
    for line in lines:
        print(line, file=stream)
    if code == 1:
        print(f"::error file={MANIFEST}::Plugin files changed without a version bump",
              file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
