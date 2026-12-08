"""
Golden planner tests: every synthetic scenario in tests/golden_scenarios.py
must produce exactly the frozen payload in tests/golden_plans/<name>.json.

A failure here means the planner's output changed: a verdict, an object
name, an insertion point or a line of FortiGate CLI. If the change is
intended, regenerate the frozen files and review the JSON diff in the PR:

    PYTHONPATH=. python tests/golden_scenarios.py --update
    PYTHONPATH=. python scripts/sync_eval_mocks.py

No model calls and no live systems: these run in the normal unit-test job.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

from golden_scenarios import SCENARIOS, dump, golden_path, run_scenario  # noqa: E402
from render_report import validate_payload  # noqa: E402
from sync_eval_mocks import (  # noqa: E402
    CASE_SCENARIOS,
    TOOLS_JSON,
    mock_path,
    render_mock,
    render_tools_json,
)

_REGEN = ("Planner output changed. If intended, run "
          "`PYTHONPATH=. python tests/golden_scenarios.py --update` and "
          "`PYTHONPATH=. python scripts/sync_eval_mocks.py`, then review the diff.")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s.name for s in SCENARIOS])
def test_planner_matches_golden(scenario):
    path = golden_path(scenario.name)
    assert path.exists(), f"missing {path.name}. {_REGEN}"
    actual = dump(run_scenario(scenario))
    expected = path.read_text(encoding="utf-8")
    assert actual == expected, _REGEN


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s.name for s in SCENARIOS])
def test_golden_payload_renders(scenario):
    payload = json.loads(golden_path(scenario.name).read_text(encoding="utf-8"))
    if "error" in payload:
        assert payload.get("error_source"), "planner errors must name their source"
        return
    validate_payload({k: v for k, v in payload.items() if k != "warnings"})


def test_golden_set_covers_every_outcome():
    statuses = set()
    for scenario in SCENARIOS:
        payload = json.loads(golden_path(scenario.name).read_text(encoding="utf-8"))
        statuses.add(payload["cli"]["status"] if "cli" in payload else "error")
    assert statuses >= {"new_rule", "already_covered", "blocked_exception",
                        "unknown_no_action", "error"}


def test_new_rule_scenario_key_facts():
    """Spot-check the facts the Claude evals grade on, so a regenerated
    golden file can't silently drift away from what the eval graders expect."""
    payload = json.loads(golden_path("new_rule").read_text(encoding="utf-8"))
    fw = payload["cli"]["per_firewall"][0]
    assert payload["zone_verdict"]["verdict"] == "ALLOWED"
    assert payload["existing_rules"]["LAB-FW01"]["status"] == "NEW RULE"
    assert 'set name "CHG0001001_PORT1_TO_PORT2_001"' in fw["policy"]["cli"]
    assert "move <new-id> before 99" in fw["policy"]["cli"]


@pytest.mark.parametrize("case", sorted(CASE_SCENARIOS))
def test_eval_mocks_match_golden(case):
    """The plugin evals' stand-in plan_change must return the frozen payload."""
    path = mock_path(case)
    assert path.exists(), f"missing {path}. {_REGEN}"
    assert path.read_text(encoding="utf-8") == render_mock(case), _REGEN


def test_eval_tool_schema_matches_server():
    """The stand-in plan_change must advertise the production tool's schema."""
    assert TOOLS_JSON.exists(), f"missing {TOOLS_JSON}. {_REGEN}"
    assert TOOLS_JSON.read_text(encoding="utf-8") == render_tools_json(), _REGEN
