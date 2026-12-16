#!/usr/bin/env python3
"""
Run the offline policy_sanitize package that ships inside the 4tAnalyst plugin.

The plugin is installed as a copy of this repository, so `policy_sanitize/`
sits next to `scripts/` in the plugin's folder. This launcher puts that folder
first on the import path and hands every argument to the package's own CLI,
so /sanitize-policy and /review-policy work from a plugin install with no
clone, no `uv` and no `pip install`:

    python3 "${CLAUDE_PLUGIN_ROOT}/scripts/policy_sanitize_cli.py" sanitize ...
    python3 "${CLAUDE_PLUGIN_ROOT}/scripts/policy_sanitize_cli.py" render-review ...

It works the same way from a clone (`python3 scripts/policy_sanitize_cli.py`).
Stdlib only. It adds no output of its own on success, so the CLI's rule of
never echoing file contents or argument values still holds.
"""
from __future__ import annotations

import sys
from pathlib import Path

if sys.version_info < (3, 11):
    print("error: policy_sanitize needs Python 3.11 or later", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import policy_sanitize  # noqa: E402

if Path(policy_sanitize.__file__).resolve().parent != ROOT / "policy_sanitize":
    # Another copy shadowed the bundled one; refuse rather than run unknown code.
    print("error: bundled policy_sanitize not found next to scripts/", file=sys.stderr)
    raise SystemExit(2)

from policy_sanitize.__main__ import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
