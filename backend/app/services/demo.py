"""
Public demo mode (DEMO_MODE=true).

- Visitors sign in with a shared Analyst account shown on the login page.
- Any signed-in visitor can launch one simulated attack at a time. It runs
  in a background thread, writing log lines in real time into logs/, which
  the file monitor turns into live alerts.
- Demo data is wiped and reloaded from samples/ every DEMO_RESET_HOURS, so
  whatever visitors change (notes, statuses, uploads) doesn't accumulate.
"""
import asyncio
import glob
import os
import shutil
import threading
from datetime import datetime

from backend.app.database.session import SessionLocal
from backend.app.models import Alert, Log, Report, User
from backend.app.models.incident import Incident
from backend.app.services.ingest import analyze_sample_logs
from backend.app.services.watchdog_monitor import MONITOR_DIR, monitor_service

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
# Folders a reset clears (tests point these at temporary directories)
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
LOGS_DIR = MONITOR_DIR

DEMO_USERNAME = "analyst"
DEMO_PASSWORD = "analyst123"
KEEP_USERS = ("admin", DEMO_USERNAME)

# Shown on the dashboard. Order = order of the buttons.
DEMO_SCENARIOS = {
    "account-takeover": "One attacker's full kill chain: scan, brute force, login, sudo, backdoor account, malware.",
    "web-attack": "sqlmap SQL injection, XSS, command injection, path traversal and a web shell upload.",
    "recon": "Port scan, SSH username probing and a Nikto scan for secrets.",
    "brute-force": "SSH brute force on root, then password spraying across accounts.",
    "http-flood": "Three minutes of normal traffic, then a request flood. Takes about 4 minutes.",
}


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def demo_enabled() -> bool:
    return _flag("DEMO_MODE")


def reset_hours() -> float:
    try:
        return max(0.0, float(os.getenv("DEMO_RESET_HOURS", "6")))
    except ValueError:
        return 6.0


def demo_speed() -> float:
    try:
        return min(10.0, max(0.5, float(os.getenv("DEMO_SPEED", "2"))))
    except ValueError:
        return 2.0


class DemoRunner:
    """Runs at most one simulated attack at a time, in a background thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self.scenario: str | None = None
        self.started_at: datetime | None = None
        self.finished_at: datetime | None = None
        self.last_scenario: str | None = None
        self.lines_written = 0
        self.error: str | None = None
        self._sim = None

    @property
    def running(self) -> bool:
        return self.scenario is not None

    def status(self) -> dict:
        sim = self._sim
        return {
            "running": self.running,
            "scenario": self.scenario,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "last_scenario": self.last_scenario,
            "lines_written": sim.lines_written if sim else self.lines_written,
            "monitor_active": monitor_service.is_running,
            "error": self.error,
        }

    def start(self, scenario: str, loop: asyncio.AbstractEventLoop | None) -> bool:
        """False if an attack is already running."""
        from simulator.scenarios import Simulator, run

        with self._lock:
            if self.running:
                return False
            if not monitor_service.is_running:
                monitor_service.start(loop=loop)
            self.scenario, self.started_at, self.finished_at, self.error = scenario, datetime.now(), None, None
            self._sim = Simulator(out_dir=LOGS_DIR, live=True, speed=demo_speed(), echo=False)

        def work():
            try:
                run(self._sim, [scenario], noise=True)
            except Exception as exc:             # keep the runner usable
                self.error = str(exc)
            finally:
                with self._lock:
                    self.lines_written = self._sim.lines_written
                    self.last_scenario, self.scenario = scenario, None
                    self.finished_at = datetime.now()

        threading.Thread(target=work, name=f"demo-{scenario}", daemon=True).start()
        return True


demo_runner = DemoRunner()


def reset_demo_data() -> dict:
    """Wipe what visitors can change and reload the bundled samples.
    Skipped while an attack is running (its alerts would be split)."""
    if demo_runner.running:
        return {"reset": False, "reason": "an attack simulation is running"}
    db = SessionLocal()
    try:
        db.query(Alert).delete()
        db.query(Incident).delete()
        db.query(Log).delete()
        db.query(Report).delete()
        db.query(User).filter(User.username.notin_(KEEP_USERS)).delete(synchronize_session=False)
        db.commit()

        for folder in (REPORTS_DIR, UPLOADS_DIR):
            for path in glob.glob(os.path.join(folder, "*")):
                if os.path.basename(path) == ".gitkeep":
                    continue
                shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
        # Old attack logs; the monitor treats re-created files as new.
        for name in ("auth.log", "access.log", "syslog"):
            path = os.path.join(LOGS_DIR, name)
            if os.path.isfile(path):
                os.remove(path)

        results = analyze_sample_logs(db)
        print(f"[DEMO] Reset demo data: {results['alerts_generated']} sample alerts reloaded.")
        return {"reset": True, "alerts": results["alerts_generated"]}
    finally:
        db.close()


async def reset_loop():
    """Background task: reset the demo every DEMO_RESET_HOURS (0 = never)."""
    hours = reset_hours()
    if not hours:
        return
    while True:
        await asyncio.sleep(hours * 3600)
        try:
            await asyncio.to_thread(reset_demo_data)
        except Exception as exc:
            print(f"[DEMO] Reset failed: {exc}")
