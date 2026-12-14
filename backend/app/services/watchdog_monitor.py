"""
Real-time log monitor: watches logs/ and processes lines as they are appended,
like `tail -f`.

Each file keeps a byte offset, so a modification only parses the new lines.
Detection runs over a rolling buffer of the file's recent events, so patterns
that build up over several writes (e.g. 5 failed logins arriving one at a
time) are still caught. Only alerts not already stored are saved, notified
and broadcast.
"""

import os
import time
import asyncio
import threading
from typing import Optional
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from backend.app.utils.log_parsers import parse_log_text
from backend.app.detectors.engine import run_detection
from backend.app.database.session import SessionLocal
from backend.app.services.ingest import detect_log_type, save_events, save_alerts
from backend.app.services.correlation import correlate_new_alerts
from backend.app.services.notifications import dispatch_alert_notifications
from backend.app.websocket.manager import ws_manager

MONITOR_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "logs")
os.makedirs(MONITOR_DIR, exist_ok=True)

MAX_BUFFERED_EVENTS = 5000   # per file, for detection context
IGNORED_SUFFIXES = (".swp", ".tmp", "~", ".part", ".gitkeep")


class _FileState:
    def __init__(self, offset: int = 0):
        self.offset = offset
        self.events: list = []


class LogFileHandler(FileSystemEventHandler):
    def __init__(self, loop: Optional[asyncio.AbstractEventLoop] = None, directory: str = MONITOR_DIR):
        super().__init__()
        self.loop = loop
        self.directory = directory
        self.files: dict[str, _FileState] = {}
        self.lock = threading.Lock()
        # Start at the end of files that already exist: only new lines count.
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                self.files[os.path.abspath(path)] = _FileState(os.path.getsize(path))

    @staticmethod
    def _ignored(path: str) -> bool:
        name = os.path.basename(path)
        return name.startswith(".") or name.endswith(IGNORED_SUFFIXES)

    def _read_new_text(self, path: str, state: _FileState) -> str:
        size = os.path.getsize(path)
        if size < state.offset:          # truncated or rotated: start over
            state.offset = 0
            state.events = []
        if size == state.offset:
            return ""
        with open(path, "rb") as fh:
            fh.seek(state.offset)
            chunk = fh.read(size - state.offset)
        end = chunk.rfind(b"\n")
        if end == -1:                    # no complete line yet
            return ""
        state.offset += end + 1
        return chunk[:end + 1].decode("utf-8", errors="replace")

    def process_file(self, filepath: str) -> list:
        """Ingest lines appended since the last call. Returns new alerts."""
        if self._ignored(filepath) or not os.path.isfile(filepath):
            return []
        path = os.path.abspath(filepath)
        filename = os.path.basename(path)

        with self.lock:
            state = self.files.setdefault(path, _FileState())
            text = self._read_new_text(path, state)
            if not text:
                return []

            events = parse_log_text(text, detect_log_type(filename))
            if not events:
                return []
            state.events = (state.events + events)[-MAX_BUFFERED_EVENTS:]
            alerts = run_detection(state.events)

            db = SessionLocal()
            try:
                save_events(db, events, filename)
                new_alerts = save_alerts(db, alerts, default_source=filename)
                db.commit()
                correlate_new_alerts(db)
            except Exception as exc:
                db.rollback()
                print(f"[WATCHDOG] Error processing {filepath}: {exc}")
                return []
            finally:
                db.close()

        print(f"[WATCHDOG] '{filename}': {len(events)} new events, {len(new_alerts)} new alerts.")
        if new_alerts:
            dispatch_alert_notifications(new_alerts)
        self._broadcast(filename, events, new_alerts)
        return new_alerts

    def _broadcast(self, filename: str, events: list, new_alerts: list) -> None:
        if not new_alerts or not self.loop or not self.loop.is_running():
            return
        try:
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast({
                    "type": "NEW_ALERTS",
                    "filename": filename,
                    "count": len(new_alerts),
                    "events_count": len(events),
                    "alerts": new_alerts[:5],
                }),
                self.loop,
            )
        except Exception as exc:
            print(f"[WATCHDOG] Broadcast note: {exc}")

    def on_created(self, event):
        if not event.is_directory:
            time.sleep(0.1)
            self.process_file(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.process_file(event.src_path)


class RealtimeMonitorService:
    def __init__(self):
        self.observer: Optional[Observer] = None
        self.is_running: bool = False

    def start(self, loop: Optional[asyncio.AbstractEventLoop] = None):
        if self.is_running:
            return True
        try:
            event_handler = LogFileHandler(loop=loop)
            self.observer = Observer()
            self.observer.schedule(event_handler, path=MONITOR_DIR, recursive=False)
            self.observer.start()
            self.is_running = True
            print(f"[MONITOR] Real-time Log Monitor started watching: {MONITOR_DIR}")
            return True
        except Exception as exc:
            print(f"[MONITOR] Failed to start log monitor: {exc}")
            return False

    def stop(self):
        if not self.is_running or not self.observer:
            return True
        try:
            self.observer.stop()
            self.observer.join()
            self.is_running = False
            print("[MONITOR] Real-time Log Monitor stopped.")
            return True
        except Exception as exc:
            print(f"[MONITOR] Failed to stop monitor: {exc}")
            return False


monitor_service = RealtimeMonitorService()
