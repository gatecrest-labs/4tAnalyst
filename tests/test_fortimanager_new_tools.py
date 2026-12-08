from fortimanager_mcp import query


class _StubClient:
    def __init__(self, interfaces):
        self._interfaces = interfaces

    def get_device_interface_config(self, device, vlanids=None, name=None):
        return self._interfaces


def test_get_device_interface_config_summary():
    stub = _StubClient([
        {"name": "port1", "vlanid": 20, "ip": "10.1.1.1 255.255.255.0", "alias": "OT-VLAN20"},
        "not-a-dict",
    ])
    result = query.get_device_interface_config(stub, "FW01", vlanids=[20])
    assert result["device"] == "FW01"
    assert result["interface_count"] == 1
    assert result["summary"][0]["name"] == "port1"
    assert result["summary"][0]["vlanid"] == 20


class _StubProxyClient:
    def __init__(self, records):
        self._records = records

    def get_device_client_location(self, adom, device):
        return [{"response": {"results": self._records}}]


def test_get_device_client_location_filters_by_ip():
    stub = _StubProxyClient([
        {"ipv4_address": "10.1.1.5", "hostname": "hmi-01", "mac": "AA:BB:CC:DD:EE:FF",
         "fortiswitch_port_name": "port3", "fortiswitch_vlan_id": 20},
        {"ipv4_address": "10.1.1.9", "hostname": "hmi-02"},
    ])
    result = query.get_device_client_location(stub, "OT-ADOM", "FW01", ip="10.1.1.5")
    assert result["match_count"] == 1
    assert result["clients"][0]["hostname"] == "hmi-01"
    assert result["clients"][0]["vlan_id"] == 20


def test_get_device_client_location_no_filter_returns_all():
    stub = _StubProxyClient([{"ipv4_address": "10.1.1.5"}, {"ipv4_address": "10.1.1.9"}])
    result = query.get_device_client_location(stub, "OT-ADOM", "FW01")
    assert result["match_count"] == 2
    assert result["query"] is None


class _StubSdwanClient:
    def get_device_sdwan(self, device, vdom="root"):
        return {
            "zone": [{"name": "virtual-wan-link"}],
            "members": {"member": [{"seq-num": 1, "interface": "wan1"}]},
            "health-check": {"health-check": [{"name": "gcp-ping"}]},
        }


def test_get_device_sdwan_non_dict_is_degraded():
    class _C:
        def get_device_sdwan(self, device, vdom="root"):
            return None

    assert query.get_device_sdwan(_C(), "FW01")["degraded"] is True


def test_get_device_sdwan_summary():
    result = query.get_device_sdwan(_StubSdwanClient(), "FW01")
    assert result["device"] == "FW01"
    assert result["summary"]["zone_count"] == 1
    assert result["summary"]["member_count"] == 1
    assert result["summary"]["health_check_count"] == 1


class _StubSdwanListShapeClient:
    """FMG device-DB returns these tables as plain lists of dicts."""

    def get_device_sdwan(self, device, vdom="root"):
        return {
            "zone": [{"name": "overlay"}],
            "members": [
                {"seq-id": 1, "interface": "wan1", "priority": 10},
                {"seq-id": 2, "interface": "hub1-ovl", "priority": 1},
            ],
            "health-check": [{"name": "Overlay"}, {"name": "Private"}],
            "service": [
                {
                    "id": 1,
                    "name": "Voice",
                    "mode": "priority",
                    "priority-members": [2, 1],
                    "dst": ["VOICE_NET"],
                    "health-check": ["Overlay"],
                }
            ],
        }


def test_get_device_sdwan_list_shaped_tables():
    result = query.get_device_sdwan(_StubSdwanListShapeClient(), "FW01")
    s = result["summary"]
    assert s["member_count"] == 2
    assert s["health_check_count"] == 2
    assert s["rule_count"] == 1
    assert s["rules"][0]["name"] == "Voice"
    assert s["rules"][0]["mode"] == "priority"
    assert s["rules"][0]["priority_members"] == [2, 1]


class _StubSdwanMonitorClient:
    def get_device_sdwan_monitor(self, adom, device, vdom=None):
        members = [{"response": {"results": [
            {"interface": "wan1", "link": "up", "tx_bandwidth": 100, "rx_bandwidth": 90},
        ]}}]
        health = [{"response": {"results": {
            "gcp-ping": {"wan1": {"status": "up", "latency": 12, "packet_loss": 0}}
        }}}]
        return members, health


def test_get_device_sdwan_monitor_summary():
    result = query.get_device_sdwan_monitor(_StubSdwanMonitorClient(), "OT-ADOM", "FW01")
    assert result["summary"]["member_count"] == 1
    assert result["summary"]["members_up"] == 1
    assert result["summary"]["sla"][0]["health_check"] == "gcp-ping"
    assert result["summary"]["sla"][0]["interface"] == "wan1"
    assert result["summary"]["sla"][0]["status"] == "up"


class _StubSdwanSecretClient:
    def get_device_sdwan(self, device, vdom="root"):
        return {
            "members": [{"seq-id": 1, "interface": "wan1"}],
            "health-check": [{"name": "Overlay", "password": "hunter2"}],
        }


def test_get_device_sdwan_raw_is_redacted():
    result = query.get_device_sdwan(_StubSdwanSecretClient(), "FW01")
    assert "hunter2" not in repr(result)
    assert result["summary"]["health_check_count"] == 1


class _StubTemplateClient:
    def __init__(self, templates=None, config=None):
        self._templates = templates or []
        self._config = config

    def list_sdwan_templates(self, adom):
        return self._templates

    def get_sdwan_template(self, adom, name):
        return {"name": name, "type": "wanprof"}

    def get_sdwan_template_config(self, adom, name):
        return self._config


def test_list_sdwan_templates_reports_truncation():
    client = _StubTemplateClient(
        templates=[{"name": "T1"}, {"name": "T2"}, {"name": "T3"}]
    )
    result = query.list_sdwan_templates(client, "ENT-ADOM", limit=2)
    assert result["count"] == 2
    assert result["total"] == 3
    assert [t["name"] for t in result["sdwan_templates"]] == ["T1", "T2"]


def test_get_sdwan_template_returns_metadata():
    result = query.get_sdwan_template(_StubTemplateClient(), "ENT-ADOM", "TPL-BRANCH")
    assert result["name"] == "TPL-BRANCH"
    assert result["sdwan_template"]["type"] == "wanprof"


def test_get_sdwan_template_config_summary_matches_device_shape():
    cfg = {
        "zone": [{"name": "overlay"}],
        "members": [{"seq-id": 1, "interface": "wan1"}],
        "health-check": [{"name": "Overlay", "password": "hunter2"}],
        "service": [{"id": 1, "name": "Voice", "mode": "priority",
                     "priority-members": [2, 1]}],
    }
    result = query.get_sdwan_template_config(
        _StubTemplateClient(config=cfg), "ENT-ADOM", "TPL-BRANCH"
    )
    assert result["summary"]["rules"][0]["priority_members"] == [2, 1]
    assert result["summary"]["member_count"] == 1
    assert "hunter2" not in repr(result)


def test_get_sdwan_template_config_tolerates_missing_tables():
    for cfg in ({}, None):
        result = query.get_sdwan_template_config(
            _StubTemplateClient(config=cfg), "ENT-ADOM", "TPL-BRANCH"
        )
        assert result["summary"]["member_count"] == 0
        assert result["summary"]["rule_count"] == 0


class _StubBgpClient:
    def __init__(self, cfg):
        self._cfg = cfg

    def get_device_bgp_config(self, device, vdom="root"):
        return self._cfg


_BGP_CFG = {
    "as": 65001,
    "router-id": "192.0.2.1",
    "neighbor": [
        {"ip": "192.0.2.2", "remote-as": 65002, "interface": "ovl1",
         "password": "hunter2"},
    ],
    "network": [{"prefix": "198.51.100.0 255.255.255.0"}],
}


def test_get_device_bgp_summary_and_redaction():
    result = query.get_device_bgp(_StubBgpClient(_BGP_CFG), "FW01")
    s = result["summary"]
    assert s["as"] == 65001
    assert s["router_id"] == "192.0.2.1"
    assert s["neighbor_count"] == 1
    assert s["neighbors"][0] == {
        "ip": "192.0.2.2", "remote_as": 65002, "interface": "ovl1"
    }
    assert "hunter2" not in repr(result)


def test_get_device_bgp_summary_only_omits_raw():
    result = query.get_device_bgp(_StubBgpClient(_BGP_CFG), "FW01", summary_only=True)
    assert "bgp" not in result
    assert result["summary"]["neighbor_count"] == 1


def test_get_device_bgp_empty_config_not_error():
    result = query.get_device_bgp(_StubBgpClient({}), "FW01")
    assert result["summary"]["neighbor_count"] == 0
    assert "error" not in result


def test_get_device_bgp_wrapped_tables():
    cfg = {"as": 1, "neighbor": {"neighbor": [{"ip": "192.0.2.9", "remote-as": 2}]}}
    result = query.get_device_bgp(_StubBgpClient(cfg), "FW01")
    assert result["summary"]["neighbor_count"] == 1


class _UnansweredMonitorClient:
    def get_device_sdwan_monitor(self, adom, device, vdom=None):
        envelope = [{"status": {"code": -1, "message": "No tunnel"}, "response": {}}]
        return envelope, envelope


def test_monitor_unanswered_device_is_error_not_empty():
    import pytest

    from fortimanager_mcp.client import FortiManagerAPIError

    with pytest.raises(FortiManagerAPIError):
        query.get_device_sdwan_monitor(_UnansweredMonitorClient(), "ENT-ADOM", "FW01")


class _RecordingProxy:
    def __init__(self):
        self.resources = []

    def _proxy(self, action, resource, target):
        self.resources.append(resource)
        return []


def test_monitor_vdom_added_to_proxy_resource():
    from fortimanager_mcp.client import FortiManagerClient

    rec = _RecordingProxy()
    FortiManagerClient.get_device_sdwan_monitor(rec, "ENT-ADOM", "FW01", vdom="VD1")
    assert rec.resources == [
        "/api/v2/monitor/virtual-wan/members?vdom=VD1",
        "/api/v2/monitor/virtual-wan/health-check?vdom=VD1",
    ]


def test_monitor_default_vdom_none_unchanged():
    from fortimanager_mcp.client import FortiManagerClient

    rec = _RecordingProxy()
    FortiManagerClient.get_device_sdwan_monitor(rec, "ENT-ADOM", "FW01")
    assert rec.resources == [
        "/api/v2/monitor/virtual-wan/members",
        "/api/v2/monitor/virtual-wan/health-check",
    ]


class _EnvelopeMonitorClient:
    def __init__(self, envelope):
        self._envelope = envelope

    def get_device_sdwan_monitor(self, adom, device, vdom=None):
        return self._envelope, self._envelope


def test_monitor_non_answers_are_errors_not_empty():
    import pytest

    from fortimanager_mcp.client import FortiManagerAPIError

    for envelope in (
        [],
        None,
        [{"status": {"code": 0}, "target": "FW01"}],
        [{"status": {"code": 0}, "response": None}],
        [{"status": {"code": 0}, "response": {"http_status": 200, "status": "success"}}],
    ):
        with pytest.raises(FortiManagerAPIError):
            query.get_device_sdwan_monitor(
                _EnvelopeMonitorClient(envelope), "ENT-ADOM", "FW01"
            )


def test_monitor_empty_results_list_is_a_real_answer():
    envelope = [{"status": {"code": 0}, "response": {"results": []}}]
    result = query.get_device_sdwan_monitor(
        _EnvelopeMonitorClient(envelope), "ENT-ADOM", "FW01"
    )
    assert result["summary"]["member_count"] == 0


class _OddShapeBgpClient:
    def __init__(self, value):
        self._value = value

    def get_device_bgp_config(self, device, vdom="root"):
        return self._value


def test_get_device_bgp_non_dict_is_degraded_not_unconfigured():
    result = query.get_device_bgp(_OddShapeBgpClient(None), "FW01")
    assert result["degraded"] is True
    result = query.get_device_bgp(_OddShapeBgpClient([{"as": 1}]), "FW01")
    assert result["degraded"] is True
    assert result["bgp"] == [{"as": 1}]


def test_get_device_bgp_configured_flag():
    cfg_on = {"as": 65001}
    cfg_off = {"as": 0}
    on = query.get_device_bgp(_OddShapeBgpClient(cfg_on), "FW01")
    off = query.get_device_bgp(_OddShapeBgpClient(cfg_off), "FW01")
    assert on["summary"]["configured"] is True and on.get("degraded") is not True
    assert off["summary"]["configured"] is False


def test_template_config_non_dict_is_degraded():
    result = query.get_sdwan_template_config(
        _StubTemplateClient(config=None), "ENT-ADOM", "TPL-BRANCH"
    )
    assert result["degraded"] is True
    ok = query.get_sdwan_template_config(
        _StubTemplateClient(config={"members": []}), "ENT-ADOM", "TPL-BRANCH"
    )
    assert ok.get("degraded") is not True
