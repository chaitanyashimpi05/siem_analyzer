import threading

import pytest
from fastapi.testclient import TestClient

from backend.app.auth.jwt import verify_password
from backend.app.database.session import Base, SessionLocal, engine
from backend.app.main import app, seed_database
from backend.app.models import Alert, User
from backend.app.services import demo
from backend.app.api import logs as logs_api

Base.metadata.create_all(bind=engine)
seed_database()          # admin + analyst accounts (TestClient here skips startup)
client = TestClient(app)


def login(username, password):
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    return res


def headers(username, password):
    res = login(username, password)
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture(autouse=True)
def scratch_dirs(tmp_path, monkeypatch):
    """Resets delete files: never let them touch the real logs/, reports/ or uploads/."""
    for name in ("REPORTS_DIR", "UPLOADS_DIR", "LOGS_DIR"):
        folder = tmp_path / name.lower()
        folder.mkdir()
        monkeypatch.setattr(demo, name, str(folder))
    return tmp_path


@pytest.fixture
def demo_on(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("ADMIN_PASSWORD", "test-admin-pass-123")
    seed_database()
    yield
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin123")
    seed_database()


@pytest.fixture
def fake_attack(monkeypatch):
    """Replace the real (minutes-long) simulation with one we control."""
    release = threading.Event()
    started = threading.Event()

    def fake_run(sim, names, noise=True):
        started.set()
        sim.lines_written = 7
        release.wait(5)

    monkeypatch.setattr("simulator.scenarios.run", fake_run)
    monkeypatch.setattr(demo.monitor_service, "start", lambda loop=None: True)
    yield started, release
    release.set()
    for _ in range(50):
        if not demo.demo_runner.running:
            break
        threading.Event().wait(0.05)


def test_demo_off_by_default(monkeypatch):
    monkeypatch.delenv("DEMO_MODE", raising=False)
    assert client.get("/api/demo").json() == {"enabled": False}
    h = headers("analyst", "analyst123")
    assert client.post("/api/demo/simulation", json={"scenario": "recon"}, headers=h).status_code == 404


def test_demo_info_shares_only_the_analyst_account(demo_on):
    info = client.get("/api/demo").json()
    assert info["enabled"] and info["username"] == "analyst"
    assert login(info["username"], info["password"]).status_code == 200
    assert [s["name"] for s in info["scenarios"]][0] == "account-takeover"


def test_demo_admin_never_keeps_the_default_password(demo_on, monkeypatch):
    assert login("admin", "admin123").status_code == 401
    assert login("admin", "test-admin-pass-123").status_code == 200
    # Without ADMIN_PASSWORD, demo mode picks a random one
    monkeypatch.delenv("ADMIN_PASSWORD")
    seed_database()
    assert login("admin", "admin123").status_code == 401
    assert login("admin", "test-admin-pass-123").status_code == 401


def test_signup_is_off_on_the_demo(demo_on):
    res = client.post("/api/auth/register", json={"username": "visitor1", "email": "v1@example.com", "password": "password123"})
    assert res.status_code == 403


def test_simulation_needs_login_and_a_known_scenario(demo_on):
    assert client.post("/api/demo/simulation", json={"scenario": "recon"}).status_code == 401
    h = headers("analyst", "analyst123")
    assert client.post("/api/demo/simulation", json={"scenario": "rm -rf"}, headers=h).status_code == 400


def test_one_simulation_at_a_time(demo_on, fake_attack):
    started, release = fake_attack
    h = headers("analyst", "analyst123")
    res = client.post("/api/demo/simulation", json={"scenario": "web-attack"}, headers=h)
    assert res.status_code == 200 and res.json()["scenario"] == "web-attack"
    assert started.wait(2)
    assert client.post("/api/demo/simulation", json={"scenario": "recon"}, headers=h).status_code == 409
    assert client.get("/api/demo/simulation", headers=h).json()["running"] is True

    release.set()
    for _ in range(50):
        if not demo.demo_runner.running:
            break
        threading.Event().wait(0.05)
    status = client.get("/api/demo/simulation", headers=h).json()
    assert status["running"] is False and status["last_scenario"] == "web-attack" and status["lines_written"] == 7


def test_reset_is_admin_only_and_restores_samples(demo_on):
    db = SessionLocal()
    try:
        db.add(User(username="visitor2", email="v2@example.com", password_hash="x", role="Analyst"))
        db.commit()
    finally:
        db.close()

    assert client.post("/api/demo/reset", headers=headers("analyst", "analyst123")).status_code == 403
    res = client.post("/api/demo/reset", headers=headers("admin", "test-admin-pass-123"))
    assert res.status_code == 200 and res.json()["reset"] is True

    db = SessionLocal()
    try:
        users = {u.username for u in db.query(User).all()}
        assert "visitor2" not in users and {"admin", "analyst"} <= users
        assert db.query(Alert).count() == res.json()["alerts"] > 0
    finally:
        db.close()


def test_reset_waits_while_an_attack_runs(demo_on, fake_attack):
    started, _ = fake_attack
    assert demo.demo_runner.start("recon", None)
    assert started.wait(2)
    assert demo.reset_demo_data() == {"reset": False, "reason": "an attack simulation is running"}


def test_reset_clears_only_its_folders(demo_on, scratch_dirs):
    (scratch_dirs / "reports_dir" / "old.pdf").write_text("x")
    (scratch_dirs / "uploads_dir" / ".gitkeep").write_text("")
    (scratch_dirs / "logs_dir" / "auth.log").write_text("x")
    (scratch_dirs / "logs_dir" / "notes.txt").write_text("keep")
    assert demo.reset_demo_data()["reset"] is True
    assert not (scratch_dirs / "reports_dir" / "old.pdf").exists()
    assert (scratch_dirs / "uploads_dir" / ".gitkeep").exists()
    assert not (scratch_dirs / "logs_dir" / "auth.log").exists()
    assert (scratch_dirs / "logs_dir" / "notes.txt").exists()


def test_upload_size_is_capped(monkeypatch):
    monkeypatch.setattr(logs_api, "MAX_UPLOAD_BYTES", 100)
    h = headers("analyst", "analyst123")
    res = client.post("/api/logs/upload", headers=h, files={"file": ("big.log", b"x" * 101, "text/plain")})
    assert res.status_code == 413
