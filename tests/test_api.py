import pytest
from fastapi.testclient import TestClient
from fastapi.websockets import WebSocketDisconnect

from backend.app.database.session import Base, engine, SessionLocal
from backend.app.main import app
from backend.app.models import User, Alert
from backend.app.auth.jwt import get_password_hash

Base.metadata.create_all(bind=engine)
client = TestClient(app)

PROTECTED_GETS = ["/api/dashboard", "/api/alerts", "/api/logs", "/api/reports",
                  "/api/monitor/status", "/api/rules", "/api/intel/8.8.8.8"]


def _create_user(username, role):
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == username).first():
            db.add(User(username=username, email=f"{username}@example.com",
                        password_hash=get_password_hash("password123"), role=role))
            db.commit()
    finally:
        db.close()


def _token(username, role):
    _create_user(username, role)
    res = client.post("/api/auth/login", json={"username": username, "password": "password123"})
    assert res.status_code == 200
    return res.json()["access_token"]


@pytest.fixture(scope="module")
def analyst_headers():
    return {"Authorization": f"Bearer {_token('t_analyst', 'Analyst')}"}


@pytest.fixture(scope="module")
def admin_headers():
    return {"Authorization": f"Bearer {_token('t_admin', 'Admin')}"}


def test_health_is_public():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_protected_endpoints_reject_anonymous(path):
    assert client.get(path).status_code == 401


@pytest.mark.parametrize("path", PROTECTED_GETS[:6])
def test_protected_endpoints_accept_token(path, analyst_headers):
    assert client.get(path, headers=analyst_headers).status_code == 200


def test_bad_token_is_rejected():
    res = client.get("/api/alerts", headers={"Authorization": "Bearer not.a.real.token"})
    assert res.status_code == 401


def test_dashboard_shape(analyst_headers):
    data = client.get("/api/dashboard", headers=analyst_headers).json()
    assert "stats" in data and "top_ips" in data


def test_register_cannot_self_assign_admin():
    res = client.post("/api/auth/register", json={
        "username": "sneaky", "email": "sneaky@example.com",
        "password": "password123", "role": "Admin",
    })
    assert res.status_code == 201
    assert res.json()["role"] == "Analyst"


def test_register_then_login():
    payload = {"username": "new_user", "email": "new@example.com", "password": "password123"}
    assert client.post("/api/auth/register", json=payload).status_code == 201
    assert client.post("/api/auth/register", json=payload).status_code == 400  # duplicate
    res = client.post("/api/auth/login", json={"username": "new_user", "password": "password123"})
    assert res.status_code == 200
    assert res.json()["token_type"] == "bearer"


def test_wrong_password_rejected():
    _create_user("pw_user", "Analyst")
    res = client.post("/api/auth/login", json={"username": "pw_user", "password": "wrong-password"})
    assert res.status_code == 401


def _make_alert():
    db = SessionLocal()
    try:
        a = Alert(timestamp="2026-01-01T00:00:00", source_ip="1.2.3.4", severity="LOW",
                  attack_type="Test", description="test", log_source="test", status="OPEN")
        db.add(a)
        db.commit()
        return a.id
    finally:
        db.close()


def test_only_admin_can_delete_alert(analyst_headers, admin_headers):
    alert_id = _make_alert()
    assert client.delete(f"/api/alerts/{alert_id}", headers=analyst_headers).status_code == 403
    assert client.delete(f"/api/alerts/{alert_id}", headers=admin_headers).status_code == 200


@pytest.mark.parametrize("name", ["..\\..\\siem.db", "secret.txt", "..%2F..%2Fsiem.db"])
def test_report_download_rejects_bad_filenames(name, analyst_headers):
    res = client.get(f"/api/reports/{name}/download", headers=analyst_headers)
    assert res.status_code in (400, 404)


def test_invalid_ip_lookup_rejected(analyst_headers):
    assert client.get("/api/intel/not-an-ip", headers=analyst_headers).status_code == 400


def test_websocket_requires_token(analyst_headers):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/alerts") as ws:
            ws.receive_text()
    token = analyst_headers["Authorization"].split()[1]
    with client.websocket_connect(f"/ws/alerts?token={token}"):
        pass


@pytest.mark.parametrize("name", ["..\\..\\evil_auth.log", "../../evil_auth.log"])
def test_upload_cannot_write_outside_uploads(name, analyst_headers):
    import os
    from backend.app.api.logs import UPLOAD_DIR
    files = {"file": (name, b"Failed password for root from 198.51.100.1 port 1 ssh2\n", "text/plain")}
    res = client.post("/api/logs/upload", headers=analyst_headers, files=files)
    assert res.status_code == 200
    assert res.json()["filename"] == "evil_auth.log"
    saved = os.path.join(UPLOAD_DIR, "evil_auth.log")
    assert os.path.isfile(saved)
    os.remove(saved)
    escaped = os.path.abspath(os.path.join(UPLOAD_DIR, "..", "..", "evil_auth.log"))
    assert not os.path.exists(escaped)


def test_analyze_endpoint_loads_demo_samples(analyst_headers):
    res = client.post("/api/logs/analyze", headers=analyst_headers)
    assert res.status_code == 200
    results = res.json()["results"]
    assert set(results["files_processed"]) >= {"auth.log", "access.log", "syslog"}
    assert results["parsed"] > 100
    # running it again must not duplicate alerts
    again = client.post("/api/logs/analyze", headers=analyst_headers).json()["results"]
    assert again["alerts_generated"] == 0


def test_incidents_require_auth():
    assert client.get("/api/incidents").status_code == 401


def test_incident_list_detail_and_resolve(analyst_headers):
    client.post("/api/logs/analyze", headers=analyst_headers)   # demo data -> incidents
    data = client.get("/api/incidents", headers=analyst_headers).json()
    assert data["total"] >= 6
    severities = [i["severity"] for i in data["incidents"]]
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    assert severities == sorted(severities, key=rank.get, reverse=True)

    takeover = next(i for i in data["incidents"] if i["primary_ip"] == "192.0.2.77")
    detail = client.get(f"/api/incidents/{takeover['id']}", headers=analyst_headers).json()
    assert len(detail["alerts"]) == takeover["alert_count"]
    assert len(detail["kill_chain"]) == 14
    assert {k["tactic"] for k in detail["kill_chain"] if k["observed"]} == set(takeover["tactics"])
    times = [a["timestamp"] for a in detail["alerts"]]
    assert times == sorted(times)

    bad = client.patch(f"/api/incidents/{takeover['id']}", headers=analyst_headers, json={"status": "DONE"})
    assert bad.status_code == 400
    res = client.patch(f"/api/incidents/{takeover['id']}", headers=analyst_headers,
                       json={"status": "resolved", "analyst_notes": "contained"})
    assert res.json()["status"] == "RESOLVED"
    detail = client.get(f"/api/incidents/{takeover['id']}", headers=analyst_headers).json()
    assert {a["status"] for a in detail["alerts"]} == {"RESOLVED"}
    assert detail["analyst_notes"] == "contained"


def test_incident_404(analyst_headers):
    assert client.get("/api/incidents/999999", headers=analyst_headers).status_code == 404


def test_dashboard_reports_incidents(analyst_headers):
    stats = client.get("/api/dashboard", headers=analyst_headers).json()["stats"]
    assert {"incidents_total", "incidents_active", "incidents_critical"} <= set(stats)


def test_rule_catalogue(analyst_headers):
    client.post("/api/logs/analyze", headers=analyst_headers)   # demo samples fire Sigma rules
    data = client.get("/api/rules", headers=analyst_headers).json()
    from backend.app.detectors.engine import RULES
    assert [r["rule_id"] for r in data["builtin"]] == [f"builtin:{fn.__name__}" for fn in RULES]
    assert all(r["description"] and r["technique_id"] for r in data["builtin"])
    assert len(data["sigma"]) == 23 and data["skipped"] == []
    fired = [r for r in data["sigma"] if r["alert_count"] > 0]
    assert fired and all(r["author"] and r["last_fired"] for r in fired)


def test_rule_reload_is_admin_only(analyst_headers, admin_headers):
    assert client.post("/api/rules/reload", headers=analyst_headers).status_code == 403
    res = client.post("/api/rules/reload", headers=admin_headers)
    assert res.status_code == 200
    assert len(res.json()["sigma"]) == 23
