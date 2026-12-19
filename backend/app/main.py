import os
import sys
import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

load_dotenv()

from backend.app.database.session import Base, engine, SessionLocal
from backend.app.models import User, Alert, Log, Report
from backend.app.auth.jwt import get_password_hash, decode_access_token
from backend.app.auth.deps import get_current_user
from backend.app.websocket.manager import ws_manager
from backend.app.services.watchdog_monitor import monitor_service
from backend.app.services.ingest import analyze_sample_logs
from backend.app.services.correlation import correlate_new_alerts
from backend.app.database.migrate import add_missing_columns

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

@asynccontextmanager
async def lifespan(app: FastAPI):
    seed_database()
    yield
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
        # Seed default admin user
        admin = db.query(User).filter(User.username == "admin").first()
        if not admin:
            admin_user = User(
                username="admin",
                email="admin@siem.local",
                password_hash=get_password_hash("admin123"),
                role="Admin"
            )
            db.add(admin_user)
            db.commit()
            print("[STARTUP] Initialized default admin account (admin / admin123)")

        # Seed default analyst user
        analyst = db.query(User).filter(User.username == "analyst").first()
        if not analyst:
            analyst_user = User(
                username="analyst",
                email="analyst@siem.local",
                password_hash=get_password_hash("analyst123"),
                role="Analyst"
            )
            db.add(analyst_user)
            db.commit()

        # Load the bundled demo logs into an empty database
        demo = os.getenv("SEED_DEMO_DATA", "true").strip().lower() not in ("0", "false", "no")
        if demo and db.query(Alert).count() == 0:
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
