"""
End-to-end tests for psirt.engine.assess() with a fully faked FortiManager
client and HTTP client — no live systems.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import time

from psirt.engine import _device_firmware, _fmg_version, assess
from psirt.models import Advisory, AffectedRange


class FakeFMGClient:
    def __init__(self, adoms=("OT-ADOM",), devices_by_adom=None, fail_adoms=()):
        self._adoms = adoms
        self._devices_by_adom = devices_by_adom or {}
        self._fail_adoms = set(fail_adoms)

    def get_adoms(self):
        return [{"name": a} for a in self._adoms]

    def get_devices(self, adom):
        if adom in self._fail_adoms:
            raise RuntimeError("FMG timeout")
        return self._devices_by_adom.get(adom, [])

    def get_system_status(self):
        return {"Version": "7.4.5", "Host Name": "FMG-SITE-A"}

    def get_device_interface_config(self, device, vlanids=None, name=None):
        return [{"name": "port1", "allowaccess": ["ping"]}]


class _FakeHTTPClient:
    def get(self, url, timeout=None):
        class _Resp:
            status_code = 404
        return _Resp()


def _advisory():
    return Advisory(
        advisory_id="FG-IR-24-001",
        cve_ids=["CVE-2024-12345"],
        cvss_score=9.8,
        fortinet_severity="Critical",
        affected_ranges=[
            AffectedRange(product="FortiOS", min_version="7.4.0",
                          max_version="7.4.4", fixed_version="7.4.5"),
        ],
        workaround_text="",
    )


def test_assess_flags_in_range_device_as_upgrade_required_with_no_workaround():
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}],
    })
    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert result.priority == "critical"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.device == "FW01"
    assert finding.in_range is True
    assert finding.verdict == "upgrade_required"


def test_assess_out_of_range_device_is_no_action():
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW02", "os_ver": "7", "mr": 6, "patch": 0}],
    })
    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="")
    finding = result.findings[0]
    assert finding.in_range is False
    assert finding.verdict == "no_action"


def test_assess_zero_fleet_exposure_is_informational_priority():
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW02", "os_ver": "7", "mr": 6, "patch": 0}],
    })
    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert result.priority == "informational"


def test_assess_with_recognized_workaround_and_not_in_place_gives_config_change():
    adv = _advisory()
    adv.workaround_text = "Disable HTTPS admin access on all interfaces"
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}],
    })

    class _ClientWithHTTPSOpen(FakeFMGClient):
        def get_device_interface_config(self, device, vlanids=None, name=None):
            return [{"name": "port1", "allowaccess": ["https"]}]

    client = _ClientWithHTTPSOpen(devices_by_adom={
        "OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}],
    })
    result = assess(adv, client, _FakeHTTPClient(), kev_url="")
    finding = result.findings[0]
    assert finding.workaround_status == "not_in_place"
    assert finding.verdict == "config_change_required"


def test_assess_with_workaround_already_in_place_is_no_action():
    adv = _advisory()
    adv.workaround_text = "Disable HTTPS admin access on all interfaces"
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}],
    })  # default get_device_interface_config only allows "ping"
    result = assess(adv, client, _FakeHTTPClient(), kev_url="")
    finding = result.findings[0]
    assert finding.workaround_status == "in_place"
    assert finding.verdict == "no_action"


def test_assess_degraded_adom_query_marks_devices_unknown():
    client = FakeFMGClient(adoms=("OT-ADOM",), fail_adoms=("OT-ADOM",))
    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert result.degraded is True
    assert any(w for w in result.warnings)
    assert result.priority == "unknown"


def test_device_firmware_fmg_branch_suffix_stripped():
    # FortiManager returns os_ver="7.0" where ".0" is a branch suffix, NOT the
    # minor version. mr=4 is the minor, patch=11 is the patch → 7.4.11.
    assert _device_firmware({"os_ver": "7.0", "mr": 4, "patch": 11}) == "7.4.11"


def test_device_firmware_negative_patch_returns_empty():
    # patch=-1 means no specific patch tracked — treat as unknown.
    assert _device_firmware({"os_ver": "7.0", "mr": 4, "patch": -1}) == ""


def test_device_firmware_os_ver_major_only():
    # os_ver as plain integer string (no branch suffix) also works.
    assert _device_firmware({"os_ver": "7", "mr": 4, "patch": 2}) == "7.4.2"


def test_assess_fmg_branch_suffix_version_correctly_evaluated():
    # Devices with os_ver="7.0" (branch suffix format) must produce the correct
    # 3-part version for range matching, not route to unknown_needs_manual_check.
    # Advisory affects 7.4.0-7.4.4; device is 7.4.11 → no_action.
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW01", "os_ver": "7.0", "mr": 4, "patch": 11}],
    })
    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert result.findings[0].current_version == "7.4.11"
    assert result.findings[0].verdict == "no_action"


def test_assess_matches_fortimanager_itself_against_advisory():
    adv = Advisory(
        advisory_id="FG-IR-24-002",
        cve_ids=["CVE-2024-99999"],
        cvss_score=8.0,
        affected_ranges=[
            AffectedRange(product="FortiManager", min_version="7.4.0",
                          max_version="7.4.5", fixed_version="7.4.6"),
        ],
    )
    client = FakeFMGClient(devices_by_adom={"OT-ADOM": []})
    result = assess(adv, client, _FakeHTTPClient(), kev_url="")
    fmg_findings = [f for f in result.findings if f.product == "FortiManager"]
    assert len(fmg_findings) == 1
    assert fmg_findings[0].current_version == "7.4.5"
    assert fmg_findings[0].in_range is True


# --- _fmg_version normalization ---

def test_fmg_version_plain():
    assert _fmg_version("7.4.5") == "7.4.5"

def test_fmg_version_with_leading_v_and_build():
    # Typical real FortiManager string
    assert _fmg_version("v7.4.5,build2360,240702 (GA)") == "7.4.5"

def test_fmg_version_with_dash_build():
    assert _fmg_version("7.4.5-build2360") == "7.4.5"

def test_fmg_version_empty_returns_empty():
    assert _fmg_version("") == ""

def test_fmg_version_unrecognized_returns_empty():
    assert _fmg_version("unknown") == ""


# --- multi-FMG assessment ---

class _BackupFMGClient:
    """Fake secondary FortiManager running an older, affected version."""
    def get_adoms(self):
        return []

    def get_devices(self, adom):
        return []

    def get_system_status(self):
        return {"Version": "7.4.3", "Host Name": "FMG-SITE-B"}

    def get_device_interface_config(self, device, vlanids=None, name=None):
        return []


def test_assess_checks_primary_and_backup_fmg():
    adv = Advisory(
        advisory_id="FG-IR-24-003",
        cve_ids=["CVE-2024-11111"],
        cvss_score=7.5,
        affected_ranges=[
            AffectedRange(product="FortiManager", min_version="7.4.0",
                          max_version="7.4.4", fixed_version="7.4.5"),
        ],
    )
    primary = FakeFMGClient(devices_by_adom={"OT-ADOM": []})  # version 7.4.5 — not affected
    backup = _BackupFMGClient()                                # version 7.4.3 — affected
    result = assess(adv, primary, _FakeHTTPClient(), kev_url="",
                    extra_fmg_clients=[("FortiManager (backup 1: FMG-SITE-B)", backup)])
    fmg_findings = [f for f in result.findings if f.product == "FortiManager"]
    assert len(fmg_findings) == 2
    primary_f = next(f for f in fmg_findings if "primary" in f.device)
    backup_f = next(f for f in fmg_findings if "backup" in f.device)
    assert primary_f.verdict == "no_action"
    assert backup_f.verdict == "upgrade_required"


def test_assess_workaround_deadline_exceeded_skips_api_calls():
    """When the workaround check deadline is already past, no per-device API
    calls are made; devices are marked manual_verification_required and the
    assessment is flagged degraded with a warning."""
    adv = _advisory()
    adv.workaround_text = "Disable HTTPS admin access on all interfaces"

    call_log = []

    class _CountingClient(FakeFMGClient):
        def get_device_interface_config(self, device, vlanids=None, name=None):
            call_log.append(device)
            return [{"name": "port1", "allowaccess": ["https"]}]

    client = _CountingClient(devices_by_adom={
        "OT-ADOM": [
            {"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2},
            {"name": "FW02", "os_ver": "7", "mr": 4, "patch": 3},
        ],
    })
    # Deadline already in the past — budget exceeded immediately
    result = assess(adv, client, _FakeHTTPClient(), kev_url="",
                    workaround_check_deadline=time.monotonic() - 1.0)

    assert not call_log, "No API calls should be made when budget is already exceeded"
    fortios_findings = [f for f in result.findings if f.product == "FortiOS"]
    assert all(f.in_range for f in fortios_findings)
    assert all(f.workaround_status == "manual_verification_required" for f in fortios_findings)
    assert all(f.verdict == "config_change_required" for f in fortios_findings)
    assert result.degraded is True
    assert any("budget" in w.lower() or "time" in w.lower() for w in result.warnings)


def test_assess_unreachable_backup_marks_degraded():
    class _DeadClient:
        def get_system_status(self):
            raise RuntimeError("connection refused")

    adv = Advisory(
        advisory_id="FG-IR-24-004",
        cve_ids=["CVE-2024-22222"],
        affected_ranges=[
            AffectedRange(product="FortiManager", min_version="7.4.0",
                          max_version="7.4.4", fixed_version="7.4.5"),
        ],
    )
    primary = FakeFMGClient(devices_by_adom={"OT-ADOM": []})
    result = assess(adv, primary, _FakeHTTPClient(), kev_url="",
                    extra_fmg_clients=[("FortiManager (backup 1: FMG-SITE-B)", _DeadClient())])
    assert result.degraded is True
    assert any("backup" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# Feature exposure check — integration tests (assess() end-to-end)
# ---------------------------------------------------------------------------

class _FeatureCheckFMGClient(FakeFMGClient):
    """FakeFMGClient extended to support feature-check method calls."""

    def __init__(self, ssl_vpn_status="disable", ssl_vpn_raises=False, **kwargs):
        super().__init__(**kwargs)
        self._ssl_vpn_status = ssl_vpn_status
        self._ssl_vpn_raises = ssl_vpn_raises

    def get_device_vdoms(self, adom, device):
        return [{"name": "root"}]

    def get_ssl_vpn_settings(self, device, vdom="root"):
        if self._ssl_vpn_raises:
            raise RuntimeError("feature check failed")
        return {"status": self._ssl_vpn_status}


def _ssl_vpn_advisory():
    """Advisory with SSL-VPN in description — triggers feature exposure check."""
    return Advisory(
        advisory_id="FG-IR-24-SSL",
        cve_ids=["CVE-2024-99999"],
        cvss_score=9.8,
        fortinet_severity="Critical",
        affected_ranges=[
            AffectedRange(product="FortiOS", min_version="7.4.0",
                          max_version="7.4.4", fixed_version="7.4.5"),
        ],
        description="A vulnerability in SSL-VPN allows unauthenticated remote code execution.",
        workaround_text="",
    )


def test_feature_all_inactive_downgrades_upgrade_required_to_no_action():
    """Full assess() path: in-range device with SSL-VPN disabled → no_action."""
    client = _FeatureCheckFMGClient(
        ssl_vpn_status="disable",
        devices_by_adom={"OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}]},
    )
    result = assess(_ssl_vpn_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.in_range is True
    assert finding.verdict == "no_action"
    assert finding.feature_status == "inactive"
    assert "ssl_vpn" in finding.features_checked
    assert "ssl_vpn" in result.affected_features


def test_feature_all_unknown_does_not_downgrade_upgrade_required():
    """Conservative invariant: unknown feature status must NOT downgrade the verdict."""
    client = _FeatureCheckFMGClient(
        ssl_vpn_raises=True,  # check fails → "unknown"
        devices_by_adom={"OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}]},
    )
    result = assess(_ssl_vpn_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.in_range is True
    assert finding.verdict == "upgrade_required"
    assert finding.feature_status == "unknown"


def test_feature_active_does_not_affect_verdict():
    """When a feature is confirmed active, the verdict stays upgrade_required."""
    client = _FeatureCheckFMGClient(
        ssl_vpn_status="enable",
        devices_by_adom={"OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}]},
    )
    result = assess(_ssl_vpn_advisory(), client, _FakeHTTPClient(), kev_url="")
    finding = result.findings[0]
    assert finding.verdict == "upgrade_required"
    assert finding.feature_status == "active"


def test_no_feature_keywords_in_advisory_skips_feature_checks():
    """Advisory with no known feature keywords: feature_status stays not_checked."""
    adv = Advisory(
        advisory_id="FG-IR-24-GEN",
        cve_ids=["CVE-2024-00001"],
        affected_ranges=[
            AffectedRange(product="FortiOS", min_version="7.4.0",
                          max_version="7.4.4", fixed_version="7.4.5"),
        ],
        description="A memory corruption vulnerability in the kernel.",
        workaround_text="",
    )
    client = FakeFMGClient(devices_by_adom={
        "OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}],
    })
    result = assess(adv, client, _FakeHTTPClient(), kev_url="")
    finding = result.findings[0]
    assert finding.verdict == "upgrade_required"
    assert finding.feature_status == "not_checked"
    assert finding.features_checked == []
    assert result.affected_features == []


# ---------------------------------------------------------------------------
# Parallel fleet scan + progress reporting
# ---------------------------------------------------------------------------

def _many_devices(prefix, n, patch):
    return [{"name": f"{prefix}{i:02d}", "os_ver": "7", "mr": 4, "patch": patch} for i in range(n)]


def test_parallel_scan_matches_serial_scan_and_preserves_order():
    """Worker count must never change the findings or their ADOM/device order."""
    devices = {
        "ADOM-A": _many_devices("A", 7, patch=2) + _many_devices("AO", 3, patch=5),  # 5 = out of range
        "ADOM-B": _many_devices("B", 6, patch=3),
    }
    client = FakeFMGClient(adoms=("ADOM-A", "ADOM-B"), devices_by_adom=devices)

    serial = assess(_advisory(), client, _FakeHTTPClient(), kev_url="", max_workers=1)
    parallel = assess(_advisory(), client, _FakeHTTPClient(), kev_url="", max_workers=6)

    summarize = lambda r: [(f.device, f.adom, f.verdict, f.in_range) for f in r.findings]  # noqa: E731
    expected_order = [d["name"] for adom in ("ADOM-A", "ADOM-B") for d in devices[adom]]
    assert [f.device for f in serial.findings] == expected_order
    assert summarize(parallel) == summarize(serial)
    assert parallel.priority == serial.priority
    assert parallel.warnings == serial.warnings


def test_scan_concurrency_is_real_and_bounded_by_max_workers():
    import threading

    lock = threading.Lock()
    state = {"now": 0, "peak": 0}

    class _SlowClient(_FeatureCheckFMGClient):
        def get_ssl_vpn_settings(self, device, vdom="root"):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.05)
            with lock:
                state["now"] -= 1
            return {"status": "enable"}

    client = _SlowClient(devices_by_adom={"OT-ADOM": _many_devices("FW", 16, patch=2)})
    result = assess(_ssl_vpn_advisory(), client, _FakeHTTPClient(), kev_url="", max_workers=4)

    assert len(result.findings) == 16
    assert 1 < state["peak"] <= 4, f"peak concurrency {state['peak']} not in (1, 4]"


def test_max_workers_below_one_is_clamped_to_serial():
    client = FakeFMGClient(devices_by_adom={"OT-ADOM": _many_devices("FW", 3, patch=2)})
    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="", max_workers=0)
    assert [f.device for f in result.findings] == ["FW00", "FW01", "FW02"]


def test_progress_reports_every_device_from_the_calling_thread():
    import threading

    client = FakeFMGClient(devices_by_adom={"OT-ADOM": _many_devices("FW", 9, patch=2)})
    calls = []
    caller = threading.get_ident()

    def _progress(done, total, message):
        calls.append((done, total, threading.get_ident()))

    assess(_advisory(), client, _FakeHTTPClient(), kev_url="", max_workers=3, progress=_progress)

    assert calls[0][:2] == (0, 9)                       # announced before any device finishes
    assert [c[0] for c in calls] == list(range(0, 10))  # strictly 0..9, one tick per device
    assert all(c[1] == 9 for c in calls)
    assert {c[2] for c in calls} == {caller}            # never from a worker thread


def test_progress_callback_failure_does_not_fail_the_scan():
    client = FakeFMGClient(devices_by_adom={"OT-ADOM": _many_devices("FW", 4, patch=2)})

    def _boom(done, total, message):
        raise RuntimeError("progress sink is down")

    result = assess(_advisory(), client, _FakeHTTPClient(), kev_url="", progress=_boom)
    assert len(result.findings) == 4
    assert all(f.verdict == "upgrade_required" for f in result.findings)


def test_worker_exception_propagates_and_stops_queued_devices(monkeypatch):
    import psirt.engine as engine

    started = []
    real = engine._evaluate_device

    def _flaky(advisory, ranges, device_name, *args, **kwargs):
        started.append(device_name)
        if device_name == "FW00":
            raise RuntimeError("unexpected evaluator bug")
        time.sleep(0.02)
        return real(advisory, ranges, device_name, *args, **kwargs)

    monkeypatch.setattr(engine, "_evaluate_device", _flaky)
    client = FakeFMGClient(devices_by_adom={"OT-ADOM": _many_devices("FW", 60, patch=2)})

    import pytest
    with pytest.raises(RuntimeError, match="unexpected evaluator bug"):
        assess(_advisory(), client, _FakeHTTPClient(), kev_url="", max_workers=2)

    # Failure must not let the remaining queue keep hitting FortiManager.
    assert len(started) < 60


# ---------------------------------------------------------------------------
# Regressions found on the FG-IR-26-287 fleet scan
# ---------------------------------------------------------------------------

def _fg287_advisory():
    return Advisory(
        advisory_id="FG-IR-26-287",
        cve_ids=["CVE-2026-142391"],
        cvss_score=4.9,
        fortinet_severity="Medium",
        affected_ranges=[
            AffectedRange(product="FortiOS", min_version="7.4.0",
                          max_version="", fixed_version=""),
        ],
        description="Weakness in the FortiOS Web-Mode SSLVPN (SSL VPN Portal JavaScript).",
        workaround_text='Virtual Patch "FG-VD-1.0day." is available. Alternately, Disable '
                        "SSL VPN web mode (agentless VPN from 7.6.3 onwards) if not used.",
    )


class _SslOffIpsecOnClient(_FeatureCheckFMGClient):
    def get_ipsec_phase1(self, device, vdom="root"):
        return [{"name": "to-branch"}]        # IPsec active, as on nearly every device


def test_ssl_vpn_off_with_ipsec_on_is_no_action_for_an_ssl_vpn_advisory():
    """The advisory is about SSL VPN web mode only. A device with SSL VPN off must
    be 'not exposed' even though IPsec is up (it used to count as exposed)."""
    client = _SslOffIpsecOnClient(
        ssl_vpn_status="disable",
        devices_by_adom={"OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2}]},
    )
    result = assess(_fg287_advisory(), client, _FakeHTTPClient(), kev_url="")
    assert result.affected_features == ["ssl_vpn"]
    finding = result.findings[0]
    assert finding.verdict == "no_action"
    assert finding.feature_status == "inactive"


def test_time_budget_warning_not_raised_when_no_workaround_check_was_skipped():
    """Past the deadline but the advisory's workaround isn't verifiable, so nothing
    was skipped: no 'budget exceeded' warning and the scan is not marked degraded."""
    client = _SslOffIpsecOnClient(
        ssl_vpn_status="enable",
        devices_by_adom={"OT-ADOM": [{"name": "FW01", "os_ver": "7", "mr": 4, "patch": 2},
                                     {"name": "FW02", "os_ver": "7", "mr": 4, "patch": 3}]},
    )
    baseline = assess(_fg287_advisory(), client, _FakeHTTPClient(), kev_url="")
    result = assess(_fg287_advisory(), client, _FakeHTTPClient(), kev_url="",
                    workaround_check_deadline=time.monotonic() - 1.0)
    # Identical to a scan with no deadline at all (degraded here comes only from the
    # fake HTTP client failing advisory enrichment, not from the time budget).
    assert result.degraded == baseline.degraded
    assert result.warnings == baseline.warnings
    assert not any("budget" in w.lower() for w in result.warnings)
    assert {f.verdict for f in result.findings} == {"config_change_required"}
