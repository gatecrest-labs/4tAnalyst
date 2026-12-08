"""
Unit tests for per-ADOM access control in fortimanager_mcp/server.py.
All tests set allowed_adoms_var directly — no HTTP stack needed.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from fwanalyst_server.context import allowed_adoms_var


def test_require_adom_permitted():
    from fortimanager_mcp.server import _require_adom
    token = allowed_adoms_var.set({"OT-ADOM", "GAS-ADOM"})
    try:
        assert _require_adom("OT-ADOM") is None
    finally:
        allowed_adoms_var.reset(token)


def test_require_adom_denied():
    from fortimanager_mcp.server import _require_adom
    token = allowed_adoms_var.set({"OT-ADOM"})
    try:
        result = _require_adom("IT-ADOM")
        assert result is not None
        assert "IT-ADOM" in result["error"]
        assert "allowed list" in result["error"]
    finally:
        allowed_adoms_var.reset(token)


def test_require_adom_wildcard_permits_any():
    from fortimanager_mcp.server import _require_adom
    token = allowed_adoms_var.set({"*"})
    try:
        assert _require_adom("any-adom-name") is None
    finally:
        allowed_adoms_var.reset(token)


def test_require_adom_stdio_default_full_access():
    """No ContextVar set (stdio/dev mode) → defaults to full access."""
    from fortimanager_mcp.server import _require_adom
    # Do NOT set the ContextVar — simulate stdio mode
    assert _require_adom("any-adom") is None


def test_get_adoms_filters_to_allowed(monkeypatch):
    """get_adoms() returns only ADOMs in the allowed set."""
    from fortimanager_mcp import query as _query
    from fortimanager_mcp import server as fmg_server

    fake_adoms = [
        {"name": "OT-ADOM", "status": "1", "os_type": "fos", "desc": ""},
        {"name": "IT-ADOM", "status": "1", "os_type": "fos", "desc": ""},
        {"name": "GAS-ADOM", "status": "1", "os_type": "fos", "desc": ""},
    ]

    class _FakeClient:
        def __enter__(self): return self
        def __exit__(self, *a): pass

    monkeypatch.setattr(fmg_server, "_fortimanager_client", lambda: _FakeClient())
    monkeypatch.setattr(_query, "list_adoms", lambda c: fake_adoms)

    token = allowed_adoms_var.set({"OT-ADOM", "GAS-ADOM"})
    try:
        result = fmg_server.get_adoms()
        names = [a["name"] for a in result]
        assert names == ["OT-ADOM", "GAS-ADOM"]
        assert "IT-ADOM" not in names
    finally:
        allowed_adoms_var.reset(token)


def test_get_adoms_wildcard_returns_all(monkeypatch):
    from fortimanager_mcp import query as _query
    from fortimanager_mcp import server as fmg_server

    fake_adoms = [
        {"name": "OT-ADOM", "status": "1", "os_type": "fos", "desc": ""},
        {"name": "IT-ADOM", "status": "1", "os_type": "fos", "desc": ""},
    ]

    class _FakeClient:
        def __enter__(self): return self
        def __exit__(self, *a): pass

    monkeypatch.setattr(fmg_server, "_fortimanager_client", lambda: _FakeClient())
    monkeypatch.setattr(_query, "list_adoms", lambda c: fake_adoms)

    token = allowed_adoms_var.set({"*"})
    try:
        result = fmg_server.get_adoms()
        assert len(result) == 2
    finally:
        allowed_adoms_var.reset(token)


def test_get_central_snat_blocked_by_adom_guard():
    """get_central_snat rejects requests for ADOMs not in the token's allowed set."""
    from fortimanager_mcp import server as fmg_server

    token = allowed_adoms_var.set({"ALLOWED-ADOM"})
    try:
        result = fmg_server.get_central_snat(adom="OTHER-ADOM", pkg="some-pkg")
    finally:
        allowed_adoms_var.reset(token)

    assert isinstance(result, dict)
    assert "error" in result
    assert "OTHER-ADOM" in result["error"]
    assert result.get("error_code") == "forbidden"


def test_get_central_dnat_blocked_by_adom_guard():
    """get_central_dnat rejects requests for ADOMs not in the token's allowed set."""
    from fortimanager_mcp import server as fmg_server

    token = allowed_adoms_var.set({"ALLOWED-ADOM"})
    try:
        result = fmg_server.get_central_dnat(adom="OTHER-ADOM", pkg="some-pkg")
    finally:
        allowed_adoms_var.reset(token)

    assert isinstance(result, dict)
    assert "error" in result
    assert "OTHER-ADOM" in result["error"]
    assert result.get("error_code") == "forbidden"


def test_get_central_snat_returns_empty_on_object_not_found():
    """get_central_snat_rules returns [] when FortiManager returns code=-9 (object not found)."""
    from fortimanager_mcp.client import FortiManagerAPIError, FortiManagerClient

    c = FortiManagerClient(primary_host="h", primary_key="k")

    def fake_get_all(path, extra_params=None):
        raise FortiManagerAPIError("not found", code=-9)

    c._get_all = fake_get_all
    result = c.get_central_snat_rules("OT-ADOM", "some-pkg")
    assert result == []


def test_search_fqdn_rules_enforces_adom_guard(monkeypatch):
    """search_fqdn_rules must reject tokens that are not allowed for the ADOM."""
    from fortimanager_mcp import server as fmg_server

    # Restrict to OT-ADOM only
    token = allowed_adoms_var.set({"OT-ADOM"})
    try:
        result = fmg_server.search_fqdn_rules(
            adom="IT-ADOM", device="FW1", fqdns=["*.example.com"]
        )
    finally:
        allowed_adoms_var.reset(token)

    assert "error" in result
    assert "IT-ADOM" in result["error"]
    assert result.get("error_code") == "forbidden"


def test_search_fqdn_rules_permitted_adom(monkeypatch):
    """search_fqdn_rules passes through when the token allows the ADOM."""
    from fortimanager_mcp import query as _query
    from fortimanager_mcp import server as fmg_server

    class _FakeClient:
        def __enter__(self): return self
        def __exit__(self, *a): pass

    monkeypatch.setattr(fmg_server, "_fortimanager_client", lambda: _FakeClient())
    # Return a minimal valid result from search_fqdn_rules
    monkeypatch.setattr(
        _query, "search_fqdn_rules",
        lambda client, adom, device, fqdns: {
            "results": [], "degraded": False, "partial_group_match": None
        },
    )

    token = allowed_adoms_var.set({"OT-ADOM"})
    try:
        result = fmg_server.search_fqdn_rules(
            adom="OT-ADOM", device="FW1", fqdns=["*.example.com"]
        )
    finally:
        allowed_adoms_var.reset(token)

    assert "error" not in result
    assert result["degraded"] is False


def test_template_tools_denied_for_disallowed_adom():
    from fortimanager_mcp import server as fmg_server
    token = allowed_adoms_var.set({"OTHER"})
    try:
        for result in (
            fmg_server.list_sdwan_templates("ENT-ADOM"),
            fmg_server.get_sdwan_template("ENT-ADOM", "TPL-BRANCH"),
            fmg_server.get_sdwan_template_config("ENT-ADOM", "TPL-BRANCH"),
        ):
            assert "ENT-ADOM" in result["error"]
    finally:
        allowed_adoms_var.reset(token)


def test_template_name_rejects_path_chars(monkeypatch):
    from fortimanager_mcp import server as fmg_server

    def _must_not_connect():
        raise AssertionError("client must not be created for invalid input")

    monkeypatch.setattr(fmg_server, "_fortimanager_client", _must_not_connect)
    result = fmg_server.get_sdwan_template_config("ENT-ADOM", "../x")
    assert "error" in result and "error_code" in result


def test_get_device_bgp_denied_for_disallowed_adom():
    from fortimanager_mcp import server as fmg_server
    token = allowed_adoms_var.set({"OTHER"})
    try:
        result = fmg_server.get_device_bgp("ENT-ADOM", "FW01")
        assert "ENT-ADOM" in result["error"]
    finally:
        allowed_adoms_var.reset(token)


def test_device_db_tools_reject_device_outside_adom(monkeypatch):
    """A device that is not in the caller's ADOM must not be readable."""
    from fortimanager_mcp import server as fmg_server

    class _Client:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def get_device_meta(self, adom, device): return {}
        def get_device_bgp_config(self, *a, **k):
            raise AssertionError("must not read device-DB for foreign device")
        def get_device_sdwan(self, *a, **k):
            raise AssertionError("must not read device-DB for foreign device")

    monkeypatch.setattr(fmg_server, "_fortimanager_client", lambda: _Client())
    for result in (
        fmg_server.get_device_bgp("OT-ADOM", "FW-IN-OTHER-ADOM"),
        fmg_server.get_device_sdwan("OT-ADOM", "FW-IN-OTHER-ADOM"),
    ):
        assert "error" in result
        assert "OT-ADOM" in result["error"]
