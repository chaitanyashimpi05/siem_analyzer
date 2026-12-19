"""
Shared ingestion helpers used by uploads, the file monitor, demo analysis
and startup seeding: pick a parser from a filename, store events, and store
alerts without duplicating ones already in the database.
"""

import os
from sqlalchemy.orm import Session

from backend.app.models.alert import Alert
from backend.app.models.log import Log
from backend.app.utils.log_parsers import parse_log_file
from backend.app.detectors.engine import run_detection
from backend.app.services.correlation import correlate_new_alerts

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SAMPLES_DIR = os.path.join(BASE_DIR, "samples")


def detect_log_type(filename: str) -> str:
    lower = os.path.basename(filename).lower()
    if "auth" in lower or "secure" in lower:
        return "auth"
    if "access" in lower or "apache" in lower or "nginx" in lower:
        return "apache"
    if "syslog" in lower or "messages" in lower or "firewall" in lower or "ufw" in lower:
        return "syslog"
    if "win" in lower or "evtx" in lower:
        return "windows"
    if lower.endswith((".json", ".jsonl", ".ndjson")):
        return "json"
    return "generic"


def save_events(db: Session, events: list, filename: str) -> None:
    for ev in events:
        db.add(Log(
            filename=filename,
            event_type=ev.get("event_type", "INFO"),
            raw_log=ev.get("raw", ""),
            timestamp=ev.get("timestamp", ""),
        ))


def save_alerts(db: Session, alerts: list, default_source: str | None = None) -> list:
    """Insert alerts not already stored (same type, source IP and timestamp).
    Returns only the newly inserted ones, so callers notify/broadcast once."""
    new_alerts = []
    seen = set()
    for a in alerts:
        key = (a.get("attack_type"), a.get("source_ip"), a.get("timestamp"))
        if key in seen:
            continue
        seen.add(key)
        exists = db.query(Alert.id).filter(
            Alert.attack_type == key[0],
            Alert.source_ip == key[1],
            Alert.timestamp == key[2],
        ).first()
        if exists:
            continue
        db.add(Alert(
            timestamp=a.get("timestamp"),
            source_ip=a.get("source_ip"),
            destination_ip=a.get("destination_ip"),
            severity=a.get("severity"),
            attack_type=a.get("attack_type"),
            description=a.get("description"),
            log_source=a.get("log_source") or default_source,
            status="OPEN",
            mitre_technique_id=a.get("mitre_technique_id"),
            mitre_technique_name=a.get("mitre_technique_name"),
            mitre_tactic=a.get("mitre_tactic"),
            recommendation=a.get("recommendation"),
            raw_log=a.get("raw_log"),
            username=a.get("username"),
            rule_id=a.get("rule_id"),
        ))
        new_alerts.append(a)
    return new_alerts


def analyze_sample_logs(db: Session) -> dict:
    """Parse every file in samples/ and store events and new alerts."""
    result = {"parsed": 0, "alerts_generated": 0, "files_processed": []}
    if not os.path.isdir(SAMPLES_DIR):
        return result

    all_events = []
    for name in sorted(os.listdir(SAMPLES_DIR)):
        path = os.path.join(SAMPLES_DIR, name)
        if not os.path.isfile(path) or name.startswith("."):
            continue
        events = parse_log_file(path, detect_log_type(name))
        save_events(db, events, name)
        all_events.extend(events)
        result["parsed"] += len(events)
        result["files_processed"].append(name)

    new_alerts = save_alerts(db, run_detection(all_events)) if all_events else []
    db.commit()
    correlate_new_alerts(db)
    result["alerts_generated"] = len(new_alerts)
    result["new_alerts"] = new_alerts
    return result
