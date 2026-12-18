"""
Tests for psirt_mcp.server tool functions. parse_advisory's own extraction
is done by the calling LLM, not this code — these tests exercise the
shape-validation psirt_mcp applies to whatever structured dict it's given,
plus assess_fleet_exposure/render_psirt_report wiring against fakes.
"""

import sys
import threading
import time
from pathlib import Path

import anyio
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from psirt_mcp import server


def test_parse_advisory_rejects_missing_advisory_id():
    result = server.parse_advisory(
        email_text="some email text",
        extracted={"cve_ids": ["CVE-2024-12345"]},
    )
    assert "error" in result


def test_parse_advisory_accepts_well_formed_extraction():
    result = server.parse_advisory(
        email_text="some email text",
        extracted={
            "advisory_id": "FG-IR-24-001",
            "cve_ids": ["CVE-2024-12345"],
            "affected_ranges": [
                {"product": "FortiOS", "min_version": "7.4.0", "max_version": "7.4.4",
                 "fixed_version": "7.4.5"},
            ],
        },
    )
    assert result["advisory_id"] == "FG-IR-24-001"
    assert result["affected_ranges"][0]["product"] == "FortiOS"


def test_parse_advisory_rejects_malformed_cve_id():
    result = server.parse_advisory(
        email_text="x",
        extracted={"advisory_id": "FG-IR-24-001", "cve_ids": ["not-a-cve"]},
    )
    assert "error" in result


class _FakeFMGClient:
    def get_adoms(self):
        return [{"name": "OT-ADOM"}]

    def get_devices(self, adom):
        return [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}]

    def get_system_status(self):
        return {"Version": "7.4.5"}


def test_assess_fleet_exposure_returns_assessment_dict(monkeypatch):
    monkeypatch.setattr(server, "_build_fmg_client", lambda: _FakeFMGClient())
    monkeypatch.setattr(server, "_build_http_client", lambda: None)
    advisory = {
        "advisory_id": "FG-IR-24-001",
        "cve_ids": ["CVE-2024-12345"],
        "cvss_score": 9.8,
        "affected_ranges": [
            {"product": "FortiOS", "min_version": "7.4.0", "max_version": "7.4.4",
             "fixed_version": "7.4.5"},
        ],
    }
    result = server.assess_fleet_exposure(advisory)
    assert result["priority"] in ("critical", "high", "medium", "low", "informational", "unknown")
    assert "total_findings" in result
    assert "verdict_counts" in result
    # html_content is intentionally absent — the ASGI transport drops the
    # connection when the full HTML is included in a large-fleet response.
    # Callers retrieve HTML via render_psirt_report(advisory_id=...) instead.
    assert "html_content" not in result
    assert "html_error" not in result
    # Full payload must be cached for the follow-up render call.
    assert "FG-IR-24-001" in server._assessment_cache


def test_render_psirt_report_from_cache(monkeypatch):
    """render_psirt_report(advisory_id=...) retrieves the payload cached by assess_fleet_exposure."""
    monkeypatch.setattr(server, "_build_fmg_client", lambda: _FakeFMGClient())
    monkeypatch.setattr(server, "_build_http_client", lambda: None)
    advisory = {
        "advisory_id": "FG-IR-24-001",
        "cve_ids": ["CVE-2024-12345"],
        "cvss_score": 9.8,
        "affected_ranges": [
            {"product": "FortiOS", "min_version": "7.4.0", "max_version": "7.4.4",
             "fixed_version": "7.4.5"},
        ],
    }
    server.assess_fleet_exposure(advisory)   # populates cache
    result = server.render_psirt_report(advisory_id="FG-IR-24-001")
    assert "html_content" in result
    assert "FG-IR-24-001" in result["html_content"]


def test_render_psirt_report_missing_cache_returns_error():
    result = server.render_psirt_report(advisory_id="FG-IR-99-999")
    assert "error" in result
    assert "FG-IR-99-999" in result["error"]


def test_render_psirt_report_returns_html_content():
    assessment = {
        "plan_type": "psirt_advisory",
        "advisory": {
            "advisory_id": "FG-IR-24-001", "advisory_url": "", "cve_ids": ["CVE-2024-12345"],
            "published_date": "", "fortinet_severity": "Critical", "cvss_score": 9.8,
            "description": "", "affected_ranges": [], "workaround_text": "",
            "exploited_in_wild_text": "", "enrichment_degraded": False,
        },
        "findings": [],
        "out_of_scope_products": [],
        "priority": "critical",
        "priority_rationale": "CVSS 9.8",
        "kev_hit": False,
        "degraded": False,
        "warnings": [],
    }
    result = server.render_psirt_report(assessment=assessment)
    assert "html_content" in result
    assert "FG-IR-24-001" in result["html_content"]
    # Server never writes files — no html_path key
    assert "html_path" not in result


# ---------------------------------------------------------------------------
# Background scan jobs: progress, single-flight, caching, failure, logging
# ---------------------------------------------------------------------------

_RELEASES: list[threading.Event] = []


@pytest.fixture(autouse=True)
def _reset_scan_state():
    """Scan state is process-global; isolate every test and never leak a job."""
    def _clear():
        server._jobs.clear()
        server._results.clear()
        server._assessment_cache.clear()
    _clear()
    yield
    for ev in _RELEASES:            # free any gated scan still waiting
        ev.set()
    for job in list(server._jobs.values()):
        job.done.wait(timeout=5)
    _RELEASES.clear()
    _clear()


class _ManyDevicesFMGClient(_FakeFMGClient):
    def get_devices(self, adom):
        return [{"name": f"FW{i:02d}", "os_ver": "7", "mr": 4, "patch": 2} for i in range(5)]


class _GatedFMGClient(_ManyDevicesFMGClient):
    """get_devices blocks until released, so a scan stays 'running' on demand."""
    def __init__(self):
        self.release = threading.Event()
        _RELEASES.append(self.release)

    def get_devices(self, adom):
        self.release.wait(timeout=10)
        return super().get_devices(adom)


_ADVISORY = {
    "advisory_id": "FG-IR-24-002",
    "cve_ids": ["CVE-2024-12345"],
    "cvss_score": 9.8,
    "affected_ranges": [
        {"product": "FortiOS", "min_version": "7.4.0", "max_version": "7.4.4",
         "fixed_version": "7.4.5"},
    ],
}


def _patch_scan(monkeypatch, client=None, cfg=None, build_error=None):
    """Fake FMG/HTTP/config; returns a counter of FortiManager client builds."""
    builds = {"n": 0}

    def _build():
        builds["n"] += 1
        if build_error is not None and builds["n"] == 1:
            raise build_error
        return client or _ManyDevicesFMGClient()

    monkeypatch.setattr(server, "_build_fmg_client", _build)
    monkeypatch.setattr(server, "_build_http_client", lambda: None)
    monkeypatch.setattr(server, "_psirt_config", lambda: dict(cfg or {}))
    return builds


def _wait_until_settled(timeout=5.0):
    deadline = time.monotonic() + timeout
    while server._jobs and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not server._jobs, "scan job did not settle"


def test_complete_scan_returns_status_and_metadata(monkeypatch):
    _patch_scan(monkeypatch)
    result = server.assess_fleet_exposure(_ADVISORY)
    assert result["status"] == "complete"
    assert result["cached"] is False
    assert result["total_findings"] == 5
    assert result["verdict_counts"] == {"upgrade_required": 5}
    assert "scan_seconds" in result and result["completed_at"].endswith("+00:00")
    assert "html_content" not in result


def test_repeat_call_is_served_from_cache_and_refresh_rescans(monkeypatch):
    builds = _patch_scan(monkeypatch)
    first = server.assess_fleet_exposure(_ADVISORY)
    second = server.assess_fleet_exposure(_ADVISORY)
    assert builds["n"] == 1
    assert second["cached"] is True
    assert second["verdict_counts"] == first["verdict_counts"]

    third = server.assess_fleet_exposure(_ADVISORY, refresh=True)
    assert builds["n"] == 2
    assert third["cached"] is False


def test_expired_result_is_not_served(monkeypatch):
    builds = _patch_scan(monkeypatch, cfg={"result_ttl_seconds": -1})
    server.assess_fleet_exposure(_ADVISORY)
    again = server.assess_fleet_exposure(_ADVISORY)
    assert builds["n"] == 2
    assert again["cached"] is False


def test_changed_advisory_with_same_id_is_not_served_from_cache(monkeypatch):
    builds = _patch_scan(monkeypatch)
    server.assess_fleet_exposure(_ADVISORY)
    changed = {**_ADVISORY, "cvss_score": 4.0}
    result = server.assess_fleet_exposure(changed)
    assert builds["n"] == 2
    assert result["cached"] is False


def test_slow_scan_returns_running_then_next_call_attaches_to_same_scan(monkeypatch):
    client = _GatedFMGClient()
    builds = _patch_scan(monkeypatch, client=client, cfg={"wait_seconds": 0.05})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    first = server.assess_fleet_exposure(_ADVISORY)
    assert first["status"] == "running"
    assert first["progress"]["done"] == 0
    assert "does not start a new one" in first["message"]

    second = server.assess_fleet_exposure(_ADVISORY)   # still gated
    assert second["status"] == "running"
    assert builds["n"] == 1, "a second call must attach, not start another scan"

    client.release.set()
    monkeypatch.setattr(server, "_psirt_config", lambda: {"wait_seconds": 10})
    final = server.assess_fleet_exposure(_ADVISORY)
    assert final["status"] == "complete"
    assert final["total_findings"] == 5
    assert builds["n"] == 1


def test_scan_finishes_and_caches_even_if_the_caller_never_returns(monkeypatch):
    client = _GatedFMGClient()
    _patch_scan(monkeypatch, client=client, cfg={"wait_seconds": 0.02})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    assert server.assess_fleet_exposure(_ADVISORY)["status"] == "running"
    client.release.set()                 # nobody is waiting on the scan any more
    _wait_until_settled()

    rendered = server.render_psirt_report(advisory_id="FG-IR-24-002")
    assert "html_content" in rendered
    assert "FG-IR-24-002" in rendered["html_content"]


def test_render_reports_a_running_scan_instead_of_missing_cache(monkeypatch):
    client = _GatedFMGClient()
    _patch_scan(monkeypatch, client=client, cfg={"wait_seconds": 0.02})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    server.assess_fleet_exposure(_ADVISORY)
    result = server.render_psirt_report(advisory_id="FG-IR-24-002")
    assert "still running" in result["error"]
    assert "No cached" not in result["error"]


def test_second_advisory_is_refused_while_another_scan_runs(monkeypatch):
    client = _GatedFMGClient()
    _patch_scan(monkeypatch, client=client, cfg={"wait_seconds": 0.02})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    server.assess_fleet_exposure(_ADVISORY)
    other = server.assess_fleet_exposure({**_ADVISORY, "advisory_id": "FG-IR-24-777"})
    assert "Another fleet scan is already running" in other["error"]
    assert "FG-IR-24-002" in other["error"]


def test_changed_content_while_same_id_is_running_is_refused(monkeypatch):
    client = _GatedFMGClient()
    _patch_scan(monkeypatch, client=client, cfg={"wait_seconds": 0.02})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    server.assess_fleet_exposure(_ADVISORY)
    result = server.assess_fleet_exposure({**_ADVISORY, "cvss_score": 1.0})
    assert "different advisory content" in result["error"]


def test_failed_scan_reports_error_and_retry_starts_fresh(monkeypatch):
    builds = _patch_scan(monkeypatch, build_error=RuntimeError("FMG unreachable"))
    failed = server.assess_fleet_exposure(_ADVISORY)
    assert "FMG unreachable" in failed["error"]
    assert not server._jobs, "a failed job must not block retries"

    retry = server.assess_fleet_exposure(_ADVISORY)
    assert retry["status"] == "complete"
    assert builds["n"] == 2


def test_progress_is_relayed_to_ctx_while_waiting(monkeypatch):
    """The waiting call (an anyio worker thread under MCP) emits strictly
    increasing progress notifications as the job advances."""
    import psirt.engine as engine

    real = engine._evaluate_device

    def _slow(*args, **kwargs):
        time.sleep(0.04)
        return real(*args, **kwargs)

    monkeypatch.setattr(engine, "_evaluate_device", _slow)
    _patch_scan(monkeypatch, cfg={"max_workers": 1, "wait_seconds": 10})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    calls = []

    class _Ctx:
        async def report_progress(self, progress, total=None, message=None):
            calls.append((progress, total, message))

    async def _run():
        return await anyio.to_thread.run_sync(
            lambda: server.assess_fleet_exposure(_ADVISORY, ctx=_Ctx())
        )

    result = anyio.run(_run)

    assert result["status"] == "complete"
    values = [c[0] for c in calls]
    assert values, "expected progress notifications"
    assert values == sorted(set(values)), "progress must strictly increase"
    assert all(c[1] in (None, 5) for c in calls)


def test_progress_sink_failure_never_fails_the_call(monkeypatch):
    import psirt.engine as engine

    real = engine._evaluate_device
    monkeypatch.setattr(engine, "_evaluate_device",
                        lambda *a, **k: (time.sleep(0.04), real(*a, **k))[1])
    _patch_scan(monkeypatch, cfg={"max_workers": 1, "wait_seconds": 10})
    monkeypatch.setattr(server, "_POLL_SECONDS", 0.01)

    class _BrokenCtx:
        async def report_progress(self, *a, **k):
            raise RuntimeError("client went away")

    # Called outside any event loop, so the hop back to the loop itself fails.
    result = server.assess_fleet_exposure(_ADVISORY, ctx=_BrokenCtx())
    assert result["status"] == "complete"


def test_scan_progress_is_logged_for_journalctl(monkeypatch, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="psirt_mcp")
    _patch_scan(monkeypatch)
    server.assess_fleet_exposure(_ADVISORY)
    messages = [r.getMessage() for r in caplog.records]
    assert "psirt FG-IR-24-002 started" in messages
    assert "psirt FG-IR-24-002 5/5" in messages
    assert any(m.startswith("psirt FG-IR-24-002 done in ") for m in messages)


def test_failed_scan_is_logged_with_traceback(monkeypatch, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="psirt_mcp")
    _patch_scan(monkeypatch, build_error=RuntimeError("boom"))
    server.assess_fleet_exposure(_ADVISORY)
    failed = [r for r in caplog.records if r.getMessage() == "psirt FG-IR-24-002 failed"]
    assert failed and failed[0].exc_info is not None


def test_assess_fleet_exposure_passes_configured_worker_count(monkeypatch):
    _patch_scan(monkeypatch, cfg={"max_workers": 3})
    seen = {}
    real_assess = server.assess

    def _spy(*args, **kwargs):
        seen["max_workers"] = kwargs.get("max_workers")
        return real_assess(*args, **kwargs)

    monkeypatch.setattr(server, "assess", _spy)
    server.assess_fleet_exposure(_ADVISORY)
    assert seen["max_workers"] == 3


def test_assess_fleet_exposure_defaults_to_six_workers(monkeypatch):
    from psirt.engine import DEFAULT_MAX_WORKERS

    _patch_scan(monkeypatch)
    seen = {}
    real_assess = server.assess
    monkeypatch.setattr(server, "assess",
                        lambda *a, **k: (seen.update(k), real_assess(*a, **k))[1])
    server.assess_fleet_exposure(_ADVISORY)
    assert DEFAULT_MAX_WORKERS == 6
    assert seen["max_workers"] == 6


def test_ctx_is_injected_and_hidden_from_schema_via_unified_server_registration():
    """The real registration path wraps tools in _logged(); ctx must still be
    detected as the context kwarg and must not leak into the tool's input schema."""
    from fwanalyst_server import server as unified

    tool = unified.mcp._tool_manager.get_tool("assess_fleet_exposure")
    assert tool.context_kwarg == "ctx"
    assert list(tool.parameters["properties"]) == ["advisory", "refresh"]


def _seed_fleet_cache():
    findings = [
        {"device": f"FW{i}", "adom": "OT-ADOM" if i % 2 else "GAS-ADOM",
         "product": "FortiOS", "current_version": "7.4.2", "in_range": True,
         "workaround_status": "not_in_place", "verdict": "upgrade_required",
         "reason": "affected"}
        for i in range(6)
    ]
    server._assessment_cache["FG-IR-24-777"] = {
        "advisory": {"advisory_id": "FG-IR-24-777", "cve_ids": [], "affected_ranges": []},
        "findings": findings, "out_of_scope_products": [], "priority": "high",
        "priority_rationale": "x", "kev_hit": False, "degraded": False, "warnings": [],
    }


def test_render_psirt_report_defaults_to_summary():
    _seed_fleet_cache()
    html = server.render_psirt_report(advisory_id="FG-IR-24-777")["html_content"]
    assert "Fleet Summary" in html and "FW0" not in html


def test_render_psirt_report_adom_param_adds_devices():
    _seed_fleet_cache()
    html = server.render_psirt_report(advisory_id="FG-IR-24-777", adom="OT-ADOM")["html_content"]
    assert "FW1" in html and "FW0" not in html


def test_render_psirt_report_unknown_adom_is_error():
    _seed_fleet_cache()
    result = server.render_psirt_report(advisory_id="FG-IR-24-777", adom="NOPE")
    assert "error" in result and "OT-ADOM" in result["error"]


def test_render_psirt_report_size_guard(monkeypatch):
    _seed_fleet_cache()
    monkeypatch.setattr(server, "_psirt_config", lambda: {"max_inline_report_bytes": 500})
    result = server.render_psirt_report(advisory_id="FG-IR-24-777", detail="all")
    assert "error" in result and "/api/psirt/FG-IR-24-777/report" in result["error"]


# --- error text that reaches callers (and the HTTP download route) ----------

def test_render_failure_returns_fixed_message_and_logs_details(monkeypatch, caplog):
    _seed_fleet_cache()
    sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
    import render_report

    def _boom(*_a, **_kw):
        raise RuntimeError("/opt/4tanalyst/scripts/templates/psirt.html: internal detail")

    monkeypatch.setattr(render_report, "render_psirt_html", _boom)
    with caplog.at_level("ERROR", logger="psirt_mcp"):
        result = server.build_report(advisory_id="FG-IR-24-777")
    assert result == {"error": "Report rendering failed. Details are in the server log."}
    assert "internal detail" in caplog.text


def test_payload_validation_message_is_shown_without_exception_type():
    result = server.build_report(assessment={"plan_type": "psirt_advisory"})
    assert "error" in result
    assert "PayloadError" not in result["error"]
    assert result["error"].strip()


def test_extra_fmg_clients_use_each_entrys_own_host_and_key(monkeypatch):
    from fortimanager_mcp import client as fmg_client_mod

    built = []

    class _FakeClient:
        def __init__(self, primary_host, primary_key, **_kw):
            built.append((primary_host, primary_key))

        def login(self):
            return None

    monkeypatch.setattr(fmg_client_mod, "FortiManagerClient", _FakeClient)
    monkeypatch.setattr(server, "_load_credentials", lambda: {"fortimanager": {"hosts": [
        {"host": "fmg-primary.example.test", "api_key": "k-primary"},
        {"host": "fmg-backup1.example.test", "api_key": "k-backup1"},
        {"host": "fmg-nokey.example.test", "api_key": ""},
        {"host": "", "api_key": "k-nohost"},
        {"host": "fmg-backup2.example.test", "api_key": "k-backup2"},
    ]}})
    extra = server._build_extra_fmg_clients()
    assert built == [("fmg-backup1.example.test", "k-backup1"),
                     ("fmg-backup2.example.test", "k-backup2")]
    assert [label for label, _ in extra] == [
        "FortiManager (backup 1: fmg-backup1.example.test)",
        "FortiManager (backup 2: fmg-backup2.example.test)",
    ]
