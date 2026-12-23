import tempfile
from fastapi.testclient import TestClient
from app.main import create_app


def _client() -> TestClient:
    f = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    f.close()
    return TestClient(create_app(db_path=f.name))


def test_01_commander_can_declare_incident():
    c = _client()
    r = c.post("/api/v1/incidents", headers={"X-Role": "commander"}, json={"title": "DB Latency", "severity": "SEV-1", "service_name": "orders-db", "owner": "Sai"})
    assert r.status_code == 201 and r.json()["status"] == "OPEN"


def test_02_viewer_blocked_from_creating_incident_rbac_403():
    c = _client()
    r = c.post("/api/v1/incidents", headers={"X-Role": "viewer"}, json={"title": "Test", "severity": "SEV-3", "service_name": "ui", "owner": "Guest"})
    assert r.status_code == 403


def test_03_unknown_role_returns_401():
    c = _client()
    r = c.post("/api/v1/incidents", headers={"X-Role": "hacker"}, json={"title": "Test", "severity": "SEV-3", "service_name": "ui", "owner": "Guest"})
    assert r.status_code == 401


def test_04_responder_can_acknowledge_but_cannot_resolve():
    c = _client()
    inc = c.post("/api/v1/incidents", headers={"X-Role": "commander"}, json={"title": "API Down", "severity": "SEV-1", "service_name": "auth", "owner": "Sai"}).json()
    ack = c.patch(f"/api/v1/incidents/{inc['id']}/status", headers={"X-Role": "responder"}, json={"status": "INVESTIGATING", "note": "Checking logs"})
    assert ack.status_code == 200 and ack.json()["acknowledged_at"] is not None
    res = c.patch(f"/api/v1/incidents/{inc['id']}/status", headers={"X-Role": "responder"}, json={"status": "RESOLVED"})
    assert res.status_code == 403


def test_05_commander_can_resolve_incident():
    c = _client()
    inc = c.post("/api/v1/incidents", headers={"X-Role": "commander"}, json={"title": "Cache Miss", "severity": "SEV-2", "service_name": "cache", "owner": "Sai"}).json()
    res = c.patch(f"/api/v1/incidents/{inc['id']}/status", headers={"X-Role": "commander"}, json={"status": "RESOLVED", "note": "Rolled back release"})
    assert res.status_code == 200 and res.json()["resolved_at"] is not None


def test_06_immutable_audit_timeline_records_all_events():
    c = _client()
    inc = c.post("/api/v1/incidents", headers={"X-Role": "commander"}, json={"title": "Timeout", "severity": "SEV-2", "service_name": "gw", "owner": "Sai"}).json()
    c.patch(f"/api/v1/incidents/{inc['id']}/status", headers={"X-Role": "responder"}, json={"status": "INVESTIGATING"})
    timeline = c.get(f"/api/v1/incidents/{inc['id']}/audit").json()["timeline"]
    assert len(timeline) == 2 and timeline[0]["action"] == "CREATED"


def test_07_postmortem_markdown_generator_works():
    c = _client()
    inc = c.post("/api/v1/incidents", headers={"X-Role": "commander"}, json={"title": "DNS Fail", "severity": "SEV-1", "service_name": "edge", "owner": "Sai"}).json()
    pm = c.get(f"/api/v1/incidents/{inc['id']}/postmortem")
    assert pm.status_code == 200 and "# Incident Postmortem" in pm.text


def test_08_missing_incident_returns_404():
    c = _client()
    assert c.patch("/api/v1/incidents/999/status", headers={"X-Role": "commander"}, json={"status": "RESOLVED"}).status_code == 404


def test_09_websocket_receives_live_incident_broadcast():
    c = _client()
    with c.websocket_connect("/ws/incidents") as ws:
        c.post("/api/v1/incidents", headers={"X-Role": "commander"}, json={"title": "WS Test", "severity": "SEV-2", "service_name": "ws", "owner": "Sai"})
        msg = ws.receive_json()
        assert msg["event"] == "incident_created"


def test_10_warroom_ui_serves_cleanly():
    c = _client()
    assert c.get("/").status_code == 200
