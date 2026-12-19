import os
from typing import Optional
from fastapi import APIRouter, Depends, File, UploadFile, HTTPException, Query
from sqlalchemy.orm import Session
from backend.app.database.session import get_db
from backend.app.models.log import Log
from backend.app.utils.log_parsers import parse_log_text
from backend.app.services.ingest import detect_log_type, save_events, save_alerts, analyze_sample_logs
from backend.app.services.correlation import correlate_new_alerts
from backend.app.detectors.engine import run_detection
from backend.app.services.notifications import dispatch_alert_notifications
from backend.app.websocket.manager import ws_manager

router = APIRouter(prefix="/logs", tags=["Logs"])

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


MAX_UPLOAD_BYTES = int(float(os.getenv("MAX_UPLOAD_MB", "10")) * 1_000_000)


@router.post("/upload")
async def upload_log_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    # Keep only the base name: the client controls this string, and a name
    # like "..\\..\\backend\\app\\main.py" must not escape uploads/.
    filename = os.path.basename((file.filename or "").replace("\\", "/")).strip()
    if not filename or filename in (".", ".."):
        raise HTTPException(status_code=400, detail="No file uploaded")

    log_type = detect_log_type(filename)
    contents = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File too large: the limit is {MAX_UPLOAD_BYTES // 1_000_000} MB.")
    text = contents.decode("utf-8", errors="replace")

    with open(os.path.join(UPLOAD_DIR, filename), "w", encoding="utf-8") as f:
        f.write(text)

    events = parse_log_text(text, log_type)
    alerts = run_detection(events) if events else []

    save_events(db, events, filename)
    new_alerts = save_alerts(db, alerts, default_source=filename)
    db.commit()
    correlate_new_alerts(db)

    if new_alerts:
        dispatch_alert_notifications(new_alerts)
        await ws_manager.broadcast({"type": "NEW_ALERTS", "filename": filename,
                                    "count": len(new_alerts), "events_count": len(events),
                                    "alerts": new_alerts[:5]})

    severity_counts = {
        level.lower(): sum(1 for a in alerts if a.get("severity") == level)
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    return {
        "status": "ok",
        "filename": filename,
        "log_type": log_type,
        "parsed": len(events),
        "alerts": len(new_alerts),
        "severity_breakdown": severity_counts
    }

@router.get("")
def list_logs(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=500),
    filename: Optional[str] = None,
    db: Session = Depends(get_db)
):
    query = db.query(Log)
    if filename:
        query = query.filter(Log.filename.ilike(f"%{filename}%"))

    total = query.count()
    logs = query.order_by(Log.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
    return {
        "logs": logs,
        "total": total,
        "page": page,
        "per_page": per_page
    }


@router.post("/analyze")
def analyze_default_logs(db: Session = Depends(get_db)):
    """Analyze the bundled demo logs in samples/."""
    results = analyze_sample_logs(db)
    new_alerts = results.pop("new_alerts")
    if new_alerts:
        dispatch_alert_notifications(new_alerts)
    return {"status": "ok", "results": results}
