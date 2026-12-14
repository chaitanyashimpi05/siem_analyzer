from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime
from backend.app.database.session import Base


class Incident(Base):
    """A group of related alerts: same attacker IP or acting account, close in time."""
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    summary = Column(Text, default="")
    severity = Column(String(20), index=True, nullable=False)       # CRITICAL, HIGH, MEDIUM, LOW
    status = Column(String(30), index=True, default="OPEN")        # OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE
    primary_ip = Column(String(50), index=True, default="N/A")
    entities = Column(Text, default="")                             # "ip:1.2.3.4,user:deploy"
    tactics = Column(Text, default="")                              # ATT&CK tactics, matrix order, comma-separated
    alert_count = Column(Integer, default=0)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False, index=True)
    assigned_to = Column(String(50), default="Unassigned")
    analyst_notes = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
