"""
Golden planner scenarios: synthetic change requests with frozen expected output.

Each scenario runs a request through the real ``plan_change`` MCP tool
(``fwanalyst_server.server.plan_change``) with fake FortiManager and 4THealth
clients, so the whole deterministic path is exercised: zone verdict,
existing-rule search, object reuse, insertion point, naming/logging/approval
and FortiGate CLI. ``tests/test_golden_plans.py`` compares the result with the
frozen JSON in ``tests/golden_plans/<name>.json``.

The same frozen JSON is what the plugin evals' stand-in 4tanalyst server
returns (``evals/<case>/mocks/4tanalyst/plan_change.md``), so the Claude-layer
evals and the planner tests always agree on what the planner says.

All data here is synthetic: lab device names, RFC 1918 addresses and made-up
ticket numbers. Never put real IPs, hostnames or rule names in this file.

Regenerate the frozen files after an intentional planner change:

    PYTHONPATH=. python tests/golden_scenarios.py --update

then review the JSON diff like any other code change, because it is exactly
what engineers will see.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
GOLDEN_DIR = Path(__file__).resolve().parent / "golden_plans"
EVALS_DIR = REPO_ROOT / "evals"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


# ---------------------------------------------------------------------------
# Synthetic data sources
# ---------------------------------------------------------------------------

LAB_FW = "LAB-FW01"
LAB_ADOM = "root"

# An existing allow rule for 10.20.1.0/24 -> 10.30.5.0/24 on HTTPS, then a
# catch-all deny. Anything not on HTTPS between those subnets needs a rule.
_DEFAULT_POLICIES = [
    {"policyid": 10, "name": "app-web-allow", "status": "enable",
     "action": 1, "schedule": ["always"],
     "srcaddr": ["NET_10.20.1.0"], "dstaddr": ["NET_10.30.5.0"],
     "service": ["HTTPS"], "srcintf": ["port1"], "dstintf": ["port2"],
     "logtraffic": 2},
    {"policyid": 99, "name": "deny-all", "status": "enable",
     "action": 0, "schedule": ["always"],
     "srcaddr": ["all"], "dstaddr": ["all"], "service": ["ALL"],
     "srcintf": ["any"], "dstintf": ["any"], "logtraffic": 2},
]


class GoldenFMG:
    """Fake FortiManager client with one lab firewall and one policy package."""

    def __init__(self, fail_pkgs: tuple[str, ...] = ()):
        self._fail = set(fail_pkgs)

    def get_devices(self, adom):
        return [{"name": LAB_FW}]

    def get_policy_packages(self, adom):
        pkgs = [{"name": "lab-pkg", "scope member": [{"name": LAB_FW}]}]
        for name in sorted(self._fail):
            pkgs.append({"name": name, "scope member": [{"name": LAB_FW}]})
        return pkgs

    def get_policies(self, adom, pkg):
        if pkg in self._fail:
            from fortimanager_mcp.client import FortiManagerAPIError
            raise FortiManagerAPIError("timeout", code=-1)
        return [dict(p) for p in _DEFAULT_POLICIES]

    def get_address_objects(self, adom):
        return [
            {"name": "NET_10.20.1.0", "type": "ipmask", "subnet": "10.20.1.0/24"},
            {"name": "NET_10.30.5.0", "type": "ipmask", "subnet": "10.30.5.0/24"},
            {"name": "H_10.20.1.15", "type": "ipmask", "subnet": "10.20.1.15/32"},
        ]

    def get_address_groups(self, adom):
        return []

    def get_global_address_objects(self):
        return []

    def get_global_address_groups(self):
        return []

    def get_service_objects(self, adom):
        return [
            {"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"},
            {"name": "SVC_TCP_8443", "protocol": "TCP/UDP/SCTP",
             "tcp-portrange": "8443"},
        ]

    def get_service_groups(self, adom):
        return []

    def get_vip_objects(self, adom):
        return []

    def get_device_interfaces(self, adom, device):
        return [
            {"name": "port1", "ip": "10.20.0.1 255.255.0.0", "status": "up"},
            {"name": "port2", "ip": "10.30.5.1 255.255.255.0", "status": "up"},
        ]

    def get_device_meta(self, adom, device):
        return {}


class GoldenZone:
    """Fake 4THealth zone-policy client; the verdict can vary by destination."""

    def __init__(self, verdict: str = "ALLOWED",
                 verdict_by_dst: dict[str, str] | None = None):
        self._verdict = verdict
        self._by_dst = verdict_by_dst or {}

    def query(self, src, dst, service="", verbose=True):
        return [{"src": src, "dst": dst, "service": service,
                 "verdict": self._by_dst.get(dst, self._verdict),
                 "src_zones": ["LAB Corp Internal"],
                 "dst_zones": ["LAB App DMZ"],
                 "governing": [{"policy_set": "LAB-PS", "access_type": "allow all",
                                "severity": "high"}],
                 "all_policies": []}]

    def zones(self):
        return {"zones": [
            {"name": "LAB Corp Internal", "domain": "IT"},
            {"name": "LAB App DMZ", "domain": "IT"},
        ]}

    def policies(self):
        return []


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    request: dict[str, Any]
    verdict: str = "ALLOWED"
    verdict_by_dst: dict[str, str] = field(default_factory=dict)
    fail_pkgs: tuple[str, ...] = ()


def _req(src: str, dst: str, service: str, ticket: str, **extra: Any) -> dict[str, Any]:
    return {
        "src": src, "dst": dst, "service": service,
        "firewalls": [f"{LAB_FW}:{LAB_ADOM}"],
        "justification": "Lab app server needs to reach the reporting API",
        "ticket_id": ticket,
        **extra,
    }


SCENARIOS: list[Scenario] = [
    Scenario(
        name="new_rule",
        description="Allowed flow on a port no rule covers: objects, rule, "
                    "insertion above the catch-all deny, and CLI.",
        request=_req("10.20.1.15", "10.30.5.20", "tcp/8443", "CHG0001001"),
    ),
    Scenario(
        name="already_covered",
        description="Allowed flow that existing rule 10 already permits: no CLI.",
        request=_req("10.20.1.15", "10.30.5.20", "443", "CHG0001002"),
    ),
    Scenario(
        name="consolidated_request",
        description="Two sources and two destinations in one call: one "
                    "consolidated policy, reused and created objects.",
        request=_req("10.20.1.15, 10.20.1.16", "10.30.5.20, 10.30.5.21",
                     "tcp/8443", "CHG0001003"),
    ),
    Scenario(
        name="blocked_exception",
        description="Zone policy blocks the flow: the rule is an exception "
                    "with its own approval chain.",
        request=_req("10.20.1.15", "10.30.5.20", "tcp/8443", "CHG0001004"),
        verdict="BLOCKED",
    ),
    Scenario(
        name="unknown_zone",
        description="Zone verdict UNKNOWN: the planner refuses to generate CLI.",
        request=_req("10.20.1.15", "10.30.5.20", "tcp/8443", "CHG0001005"),
        verdict="UNKNOWN",
    ),
    Scenario(
        name="degraded_fortimanager",
        description="One policy package failed to load: coverage can't be "
                    "trusted and the warning must lead.",
        request=_req("10.20.1.15", "10.30.5.20", "443", "CHG0001006"),
        fail_pkgs=("lab-pkg-broken",),
    ),
    Scenario(
        name="mixed_verdicts",
        description="One destination allowed, one blocked: the planner "
                    "returns an error asking for the request to be split.",
        request=_req("10.20.1.15", "10.30.5.20, 10.30.5.21", "tcp/8443",
                     "CHG0001007"),
        verdict_by_dst={"10.30.5.20": "ALLOWED", "10.30.5.21": "BLOCKED"},
    ),
]

SCENARIOS_BY_NAME = {s.name: s for s in SCENARIOS}


def run_scenario(scenario: Scenario) -> dict[str, Any]:
    """Run one scenario through the plan_change MCP tool with fake clients."""
    import fortimanager_mcp.query as fmq
    import planner.engine as eng
    from fwanalyst_server.server import plan_change

    # Fresh caches so one scenario's fake data never leaks into the next.
    for cache in (fmq._catalog_cache, fmq._policy_cache, fmq._catalog_inflight,
                  fmq._policy_inflight, fmq._global_addr_cache,
                  fmq._global_addr_inflight):
        cache.clear()

    fmg = GoldenFMG(fail_pkgs=scenario.fail_pkgs)
    zone = GoldenZone(verdict=scenario.verdict, verdict_by_dst=scenario.verdict_by_dst)
    saved = (eng._default_fmg_client, eng._default_zone_client)
    eng._default_fmg_client = lambda: fmg
    eng._default_zone_client = lambda: zone
    try:
        return plan_change(**scenario.request)
    finally:
        eng._default_fmg_client, eng._default_zone_client = saved


def dump(payload: dict[str, Any]) -> str:
    """Stable JSON text for the frozen files and the eval mocks."""
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def golden_path(name: str) -> Path:
    return GOLDEN_DIR / f"{name}.json"


def _update() -> None:
    GOLDEN_DIR.mkdir(exist_ok=True)
    for scenario in SCENARIOS:
        golden_path(scenario.name).write_text(dump(run_scenario(scenario)), encoding="utf-8")
        print(f"wrote {golden_path(scenario.name).relative_to(REPO_ROOT)}")
    print("Now run: PYTHONPATH=. python scripts/sync_eval_mocks.py")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update", action="store_true",
                        help="Rewrite tests/golden_plans/*.json from the current planner")
    args = parser.parse_args()
    if not args.update:
        parser.print_help()
        sys.exit(0)
    _update()
