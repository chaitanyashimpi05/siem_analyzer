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
                  "/api/monitor/status", "/api/intel/8.8.8.8"]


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


@pytest.mark.parametrize("path", PROTECTED_GETS[:5])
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
