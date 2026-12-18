import pytest
from fastapi.testclient import TestClient

from fwanalyst_server.admin_app import create_admin_app
from fwanalyst_server.admin_auth import save_users
from fwanalyst_server.analytics import AnalyticsDB


@pytest.fixture
def client(tmp_path):
    db = AnalyticsDB(str(tmp_path / "analytics.db"))
    users_path = str(tmp_path / "users.json")
    save_users(users_path, {})
    creds_path = str(tmp_path / "credentials.yaml")
    import yaml
    with open(creds_path, "w") as f:
        yaml.dump({"server": {"auth_token": "admintoken", "tokens": [
            {"token": "engtoken", "label": "eng1", "adoms": ["OT-ADOM"]}
        ]}}, f)
    pricing = {"default": {"input_per_million": 3.0, "output_per_million": 15.0}}
    app = create_admin_app(secret_key="test-secret-x32chars-xxxxxxxxxx",
                           db=db, users_path=users_path, creds_path=creds_path, pricing=pricing)
    return TestClient(app), db


def test_usage_endpoint_accepts_named_token(client):
    c, db = client
    r = c.post("/api/usage",
               headers={"Authorization": "Bearer engtoken"},
               json={"session_id": "s1", "input_tokens": 1000, "output_tokens": 500, "model": "default"})
    assert r.status_code == 204
    db._queue.join()
    rows = db.query_usage_events(range_seconds=3600)
    assert len(rows) == 1
    assert rows[0]["token_label"] == "eng1"
    assert rows[0]["input_tokens"] == 1000
    assert rows[0]["estimated_cost"] == pytest.approx(1000 * 3.0 / 1_000_000 + 500 * 15.0 / 1_000_000)


def test_usage_endpoint_rejects_bad_token(client):
    c, db = client
    r = c.post("/api/usage",
               headers={"Authorization": "Bearer badtoken"},
               json={"session_id": "s2", "input_tokens": 100, "output_tokens": 50, "model": "default"})
    assert r.status_code == 401


@pytest.mark.parametrize("content", [
    b'{"input_tokens": 12, "outpu',  # truncated JSON
    b"",                              # empty body
    b"[1, 2, 3]",                     # valid JSON, not an object
    b'{"input_tokens": "abc"}',       # non-numeric token count
    b'{"input_tokens": null}',        # null token count
])
def test_usage_endpoint_malformed_body_is_400(client, content):
    c, db = client
    r = c.post("/api/usage",
               headers={"Authorization": "Bearer engtoken",
                        "Content-Type": "application/json"},
               content=content)
    assert r.status_code == 400
    assert r.json() == {"error": "invalid request body"}
    db._queue.join()
    assert db.query_usage_events(range_seconds=3600) == []


def test_usage_endpoint_accepts_admin_token(client):
    c, db = client
    r = c.post("/api/usage",
               headers={"Authorization": "Bearer admintoken"},
               json={"session_id": "s3", "input_tokens": 200, "output_tokens": 100, "model": "default"})
    assert r.status_code == 204


def _seed_report():
    from psirt_mcp import server
    server._assessment_cache["FG-IR-24-778"] = {
        "advisory": {"advisory_id": "FG-IR-24-778", "cve_ids": [], "affected_ranges": []},
        "findings": [
            {"device": "FW-OT", "adom": "OT-ADOM", "product": "FortiOS",
             "current_version": "7.4.2", "in_range": True, "workaround_status": "x",
             "verdict": "upgrade_required", "reason": "r"},
            {"device": "FW-GAS", "adom": "GAS-ADOM", "product": "FortiOS",
             "current_version": "7.4.2", "in_range": True, "workaround_status": "x",
             "verdict": "upgrade_required", "reason": "r"},
        ],
        "out_of_scope_products": [], "priority": "high", "priority_rationale": "x",
        "kev_hit": False, "degraded": False, "warnings": [],
    }
    return server


def test_psirt_report_route_requires_bearer(client):
    c, _ = client
    assert c.get("/api/psirt/FG-IR-24-778/report").status_code == 401
    assert c.get("/api/psirt/FG-IR-24-778/report",
                 headers={"Authorization": "Bearer nope"}).status_code == 401


def test_psirt_report_route_admin_gets_all_detail(client):
    c, _ = client
    server = _seed_report()
    try:
        r = c.get("/api/psirt/FG-IR-24-778/report?detail=all",
                  headers={"Authorization": "Bearer admintoken"})
        assert r.status_code == 200
        assert "FW-OT" in r.text and "FW-GAS" in r.text
    finally:
        server._assessment_cache.pop("FG-IR-24-778", None)


def test_psirt_report_route_restricted_token_scoped(client):
    c, _ = client
    server = _seed_report()
    h = {"Authorization": "Bearer engtoken"}
    try:
        assert c.get("/api/psirt/FG-IR-24-778/report", headers=h).status_code == 200
        assert c.get("/api/psirt/FG-IR-24-778/report?detail=all", headers=h).status_code == 403
        assert c.get("/api/psirt/FG-IR-24-778/report?adom=GAS-ADOM", headers=h).status_code == 403
        ok = c.get("/api/psirt/FG-IR-24-778/report?adom=OT-ADOM", headers=h)
        assert ok.status_code == 200 and "FW-OT" in ok.text and "FW-GAS" not in ok.text
    finally:
        server._assessment_cache.pop("FG-IR-24-778", None)


def test_psirt_report_route_missing_cache_is_404(client):
    c, _ = client
    r = c.get("/api/psirt/FG-IR-00-000/report", headers={"Authorization": "Bearer admintoken"})
    assert r.status_code == 404


def test_psirt_report_route_render_failure_hides_exception_text(client, monkeypatch):
    import sys
    from pathlib import Path

    c, _ = client
    server = _seed_report()
    sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
    import render_report

    def _boom(*_a, **_kw):
        raise RuntimeError("/opt/4tanalyst/scripts/templates/psirt.html: internal detail")

    monkeypatch.setattr(render_report, "render_psirt_html", _boom)
    try:
        r = c.get("/api/psirt/FG-IR-24-778/report", headers={"Authorization": "Bearer admintoken"})
        assert r.status_code == 404
        assert r.json() == {"error": "Report rendering failed. Details are in the server log."}
        assert "internal detail" not in r.text and "RuntimeError" not in r.text
    finally:
        server._assessment_cache.pop("FG-IR-24-778", None)
