from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import case
from sqlalchemy.orm import Session

from backend.app.database.session import get_db
from backend.app.models.alert import Alert
from backend.app.models.incident import Incident
from backend.app.schemas.alert import AlertResponse
from backend.app.services.correlation import (
    TACTIC_ORDER, alert_time, set_incident_status, CORRELATION_WINDOW,
)

router = APIRouter(prefix="/incidents", tags=["Incidents"])

INCIDENT_STATUSES = ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
_severity_order = case(
    {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}, value=Incident.severity, else_=0
)


class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    analyst_notes: Optional[str] = None


def _serialize(inc: Incident) -> dict:
    return {
        "id": inc.id,
        "title": inc.title,
        "summary": inc.summary,
        "severity": inc.severity,
        "status": inc.status,
        "primary_ip": inc.primary_ip,
        "entities": [e for e in (inc.entities or "").split(",") if e],
        "tactics": [t for t in (inc.tactics or "").split(",") if t],
        "alert_count": inc.alert_count,
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
        "assigned_to": inc.assigned_to,
        "analyst_notes": inc.analyst_notes,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
    }


@router.get("")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if status:
        if status.upper() == "ACTIVE":
            query = query.filter(Incident.status.in_(("OPEN", "INVESTIGATING")))
        else:
            query = query.filter(Incident.status == status.upper())
    if severity:
        query = query.filter(Incident.severity == severity.upper())
    if search:
        like = f"%{search}%"
        query = query.filter(Incident.title.ilike(like) | Incident.entities.ilike(like)
                             | Incident.tactics.ilike(like))

    total = query.count()
    incidents = (query.order_by(_severity_order.desc(), Incident.last_seen.desc())
                 .offset((page - 1) * per_page).limit(per_page).all())
    return {
        "incidents": [_serialize(i) for i in incidents],
        "total": total,
        "page": page,
        "per_page": per_page,
        "correlation_window_minutes": int(CORRELATION_WINDOW.total_seconds() // 60),
    }


@router.get("/{incident_id}")
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    alerts = sorted(db.query(Alert).filter(Alert.incident_id == inc.id).all(), key=alert_time)
    seen = set(_serialize(inc)["tactics"])
    return {
        **_serialize(inc),
        "kill_chain": [{"tactic": t, "observed": t in seen} for t in TACTIC_ORDER],
        "alerts": [AlertResponse.model_validate(a) for a in alerts],
    }


@router.patch("/{incident_id}")
def update_incident(incident_id: int, update: IncidentUpdate, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    if update.status is not None:
        status = update.status.upper()
        if status not in INCIDENT_STATUSES:
            raise HTTPException(status_code=400, detail=f"status must be one of {', '.join(INCIDENT_STATUSES)}")
        set_incident_status(db, inc, status)
    if update.assigned_to is not None:
        inc.assigned_to = update.assigned_to
    if update.analyst_notes is not None:
        inc.analyst_notes = update.analyst_notes
    db.commit()
    db.refresh(inc)
    return _serialize(inc)
