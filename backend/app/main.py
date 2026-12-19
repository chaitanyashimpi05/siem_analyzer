import os
import sys
import asyncio
import secrets
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

load_dotenv()

from backend.app.database.session import Base, engine, SessionLocal
from backend.app.models import User, Alert, Log, Report
from backend.app.auth.jwt import get_password_hash, verify_password, decode_access_token
from backend.app.auth.deps import get_current_user
from backend.app.websocket.manager import ws_manager
from backend.app.services.watchdog_monitor import monitor_service
from backend.app.services.ingest import analyze_sample_logs
from backend.app.services.correlation import correlate_new_alerts
from backend.app.database.migrate import add_missing_columns
from backend.app.services import demo

from backend.app.api.auth import router as auth_router
from backend.app.api.dashboard import router as dashboard_router
from backend.app.api.alerts import router as alerts_router
from backend.app.api.logs import router as logs_router
from backend.app.api.reports import router as reports_router
from backend.app.api.monitor import router as monitor_router
from backend.app.api.health import router as health_router
from backend.app.api.intel import router as intel_router
from backend.app.api.incidents import router as incidents_router
from backend.app.api.rules import router as rules_router
from backend.app.api.demo import router as demo_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    seed_database()
    reset_task = None
    if demo.demo_enabled():
        # The hosted demo is always watching, so a visitor's attack shows up live.
        monitor_service.start(loop=asyncio.get_running_loop())
        reset_task = asyncio.create_task(demo.reset_loop())
        print(f"[DEMO] Demo mode on: data resets every {demo.reset_hours():g} h.")
    yield
    if reset_task:
        reset_task.cancel()
    if monitor_service.is_running:
        monitor_service.stop()


app = FastAPI(
    lifespan=lifespan,
    title="Enterprise SIEM Platform API",
    description="Full-Stack Security Information and Event Management Engine with Real-Time Monitoring & Threat Intel",
    version="2.0.0"
)

# CORS Setup
origins_env = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
origins = [o.strip() for o in origins_env.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Output directories (served only through authenticated API routes)
os.makedirs(os.path.join(BASE_DIR, "reports"), exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "uploads"), exist_ok=True)

# Public routers
app.include_router(auth_router, prefix="/api")
app.include_router(health_router, prefix="/api")
app.include_router(demo_router, prefix="/api")      # its routes declare their own auth

# Everything else requires a valid JWT
protected = [Depends(get_current_user)]
for r in (dashboard_router, alerts_router, incidents_router, logs_router, reports_router, monitor_router,
          intel_router, rules_router):
    app.include_router(r, prefix="/api", dependencies=protected)


def seed_database():
    Base.metadata.create_all(bind=engine)
    added = add_missing_columns(engine, Base)   # databases from older versions
    if added:
        print(f"[STARTUP] Added database columns: {', '.join(added)}")
    db = SessionLocal()
    try:
        # Admin password: ADMIN_PASSWORD if set. On the public demo, never the
        # well-known default: without ADMIN_PASSWORD it is random each start.
        admin_password = os.getenv("ADMIN_PASSWORD", "").strip()
        if not admin_password and demo.demo_enabled():
            admin_password = secrets.token_urlsafe(18)
            print("[DEMO] ADMIN_PASSWORD not set; the admin account has a random password this run.")
        admin = db.query(User).filter(User.username == "admin").first()
        if not admin:
            db.add(User(username="admin", email="admin@siem.local", role="Admin",
                        password_hash=get_password_hash(admin_password or "admin123")))
            db.commit()
            print("[STARTUP] Created the admin account" + ("." if admin_password else " (admin / admin123)."))
        elif admin_password and not verify_password(admin_password, admin.password_hash):
            admin.password_hash = get_password_hash(admin_password)
            db.commit()
            print("[STARTUP] Admin password updated from ADMIN_PASSWORD / demo mode.")

        # Analyst account (the shared account on the public demo)
        if not db.query(User).filter(User.username == demo.DEMO_USERNAME).first():
            db.add(User(username=demo.DEMO_USERNAME, email="analyst@siem.local", role="Analyst",
                        password_hash=get_password_hash(demo.DEMO_PASSWORD)))
            db.commit()

        # Load the bundled demo logs into an empty database
        seed_samples = os.getenv("SEED_DEMO_DATA", "true").strip().lower() not in ("0", "false", "no")
        if seed_samples and db.query(Alert).count() == 0:
            results = analyze_sample_logs(db)
            print(f"[STARTUP] Loaded demo data from samples/: {results['parsed']} events, "
                  f"{results['alerts_generated']} alerts.")

        # Group any alerts stored before incidents existed
        touched = correlate_new_alerts(db)
        if touched:
            print(f"[STARTUP] Correlated existing alerts into {len(touched)} incident(s).")
    except Exception as exc:
        print(f"[STARTUP] Error during startup seeding: {exc}")
    finally:
        db.close()


@app.websocket("/ws/alerts")
async def websocket_alerts_feed(websocket: WebSocket):
    # Browsers can't set headers on WebSockets, so the JWT comes as ?token=
    token = websocket.query_params.get("token", "")
    if not token or decode_access_token(token) is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


# ── Built frontend (single-server deployment) ────────────────────────────────
# When frontend/dist exists (the Docker image builds it), serve the React app
# from this server, so the UI, API and WebSocket share one origin.
FRONTEND_DIST = os.getenv("FRONTEND_DIST", os.path.join(BASE_DIR, "frontend", "dist"))

if os.path.isfile(os.path.join(FRONTEND_DIST, "index.html")):
    app.mount("/assets", StaticFiles(directory=os.path.join(FRONTEND_DIST, "assets")), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def serve_frontend(path: str):
        if path.startswith("api/") or path == "api":
            raise HTTPException(status_code=404, detail="Not found")
        file = os.path.realpath(os.path.join(FRONTEND_DIST, path))
        if path and file.startswith(os.path.realpath(FRONTEND_DIST) + os.sep) and os.path.isfile(file):
            return FileResponse(file)
        return FileResponse(os.path.join(FRONTEND_DIST, "index.html"))   # client-side routes
