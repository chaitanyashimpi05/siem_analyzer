"""
Alert correlation: groups related alerts into incidents.

Two alerts are related when they share an entity and occur within
CORRELATION_WINDOW of each other. Entities are:
  - the source IP (when it identifies a host: not N/A / localhost)
  - the account that *acted*: logged in successfully or ran sudo
    (alert["username"]). Accounts that were merely *targeted* are not
    entities: two attackers brute-forcing `root` are separate incidents.

Correlation is incremental. Each alert without an incident joins an open
incident it relates to, or starts a new one; an alert relating to several
incidents merges them into the oldest. Existing incidents keep their id,
status and notes. Closed incidents (RESOLVED / FALSE_POSITIVE) never absorb
new alerts: new activity opens a new incident.
"""

from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from backend.app.models.alert import Alert
from backend.app.models.incident import Incident

CORRELATION_WINDOW = timedelta(hours=2)
MULTI_STAGE_TACTICS = 3          # this many distinct tactics => escalate to CRITICAL
CLOSED_STATUSES = ("RESOLVED", "FALSE_POSITIVE")
NON_ENTITY_IPS = {None, "", "N/A", "localhost", "127.0.0.1", "::1", "0.0.0.0"}
NON_ENTITY_USERS = {None, "", "N/A", "unknown", "anonymous"}

# MITRE ATT&CK Enterprise tactics, in matrix order.
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


# ── helpers ──────────────────────────────────────────────────────────────────

def alert_time(alert: Alert) -> datetime:
    try:
        return datetime.fromisoformat(alert.timestamp).replace(tzinfo=None)
    except Exception:
        return alert.created_at or datetime.utcnow()


def alert_entities(alert: Alert) -> set[str]:
    entities = set()
    if alert.source_ip not in NON_ENTITY_IPS:
        entities.add(f"ip:{alert.source_ip}")
    if alert.username not in NON_ENTITY_USERS:
        entities.add(f"user:{alert.username}")
    return entities


def _split(value: str) -> set[str]:
    return {v for v in (value or "").split(",") if v}


def order_tactics(tactics) -> list[str]:
    known = [t for t in TACTIC_ORDER if t in tactics]
    return known + sorted(t for t in tactics if t not in TACTIC_ORDER)


def _gap(t: datetime, incident: Incident) -> timedelta:
    """Distance from t to the incident's [first_seen, last_seen] span."""
    if t < incident.first_seen:
        return incident.first_seen - t
    if t > incident.last_seen:
        return t - incident.last_seen
    return timedelta(0)


# ── summary ──────────────────────────────────────────────────────────────────

def refresh_incident(incident: Incident, alerts: list[Alert]) -> None:
    """Recompute an incident's derived fields from its alerts."""
    alerts = sorted({id(a): a for a in alerts}.values(), key=alert_time)
    times = [alert_time(a) for a in alerts]
    tactics = order_tactics({a.mitre_tactic for a in alerts if a.mitre_tactic})
    entities = set().union(*(alert_entities(a) for a in alerts)) if alerts else set()
    ips = Counter(a.source_ip for a in alerts if a.source_ip not in NON_ENTITY_IPS)
    users = sorted(e[5:] for e in entities if e.startswith("user:"))

    severity = max((a.severity for a in alerts), key=lambda s: SEVERITY_RANK.get(s, 0), default="LOW")
    multi_stage = len(tactics) >= MULTI_STAGE_TACTICS
    if multi_stage:
        severity = "CRITICAL"

    primary_ip = ips.most_common(1)[0][0] if ips else "N/A"
    actor = primary_ip if primary_ip != "N/A" else (f"user {users[0]}" if users else "unknown source")
    attack_types = list(dict.fromkeys(a.attack_type for a in alerts))   # in time order
    if multi_stage:
        title = f"Multi-stage attack from {actor} ({len(tactics)} tactics)"
    elif len(attack_types) <= 2:
        title = f"{' + '.join(attack_types)} from {actor}"
    else:
        title = f"{attack_types[0]}, {attack_types[1]} +{len(attack_types) - 2} more from {actor}"

    span = times[-1] - times[0] if times else timedelta(0)
    minutes = int(span.total_seconds() // 60)
    duration = "in under a minute" if minutes < 1 else f"over {minutes} min"
    parts = [f"{len(alerts)} alert(s) {duration}"]
    if tactics:
        parts.append("tactics: " + " → ".join(tactics))
    if users:
        parts.append("accounts used: " + ", ".join(users))

    incident.title = title[:200]
    incident.summary = "; ".join(parts) + "."
    incident.severity = severity
    incident.primary_ip = primary_ip
    incident.entities = ",".join(sorted(entities))
    incident.tactics = ",".join(tactics)
    incident.alert_count = len(alerts)
    incident.first_seen = times[0] if times else datetime.utcnow()
    incident.last_seen = times[-1] if times else incident.first_seen


# ── correlation ──────────────────────────────────────────────────────────────

def correlate_new_alerts(db: Session) -> list[Incident]:
    """Assign every alert without an incident. Returns incidents created or changed."""
    pending = db.query(Alert).filter(Alert.incident_id.is_(None)).all()
    if not pending:
        return []
    pending.sort(key=alert_time)

    open_incidents = db.query(Incident).filter(Incident.status.notin_(CLOSED_STATUSES)).all()
    members: dict[int, list[Alert]] = {}

    def members_of(incident: Incident) -> list[Alert]:
        if incident.id not in members:
            members[incident.id] = db.query(Alert).filter(Alert.incident_id == incident.id).all()
        return members[incident.id]

    touched: dict[int, Incident] = {}
    for alert in pending:
        entities = alert_entities(alert)
        t = alert_time(alert)
        matches = [
            inc for inc in open_incidents
            if entities & _split(inc.entities) and _gap(t, inc) <= CORRELATION_WINDOW
        ]

        if not matches:
            incident = Incident(title="", severity=alert.severity, status="OPEN",
                                first_seen=t, last_seen=t)
            db.add(incident)
            db.flush()                      # assigns incident.id
            open_incidents.append(incident)
            members[incident.id] = []
        else:
            matches.sort(key=lambda inc: inc.id)
            incident = matches[0]
            members_of(incident)            # load before moving alerts in, or they'd be counted twice
            for other in matches[1:]:       # this alert bridges incidents: merge
                if other.analyst_notes:
                    incident.analyst_notes = (incident.analyst_notes or "") + \
                        f"\n[merged from incident #{other.id}] {other.analyst_notes}"
                for a in members_of(other):
                    a.incident_id = incident.id
                    members_of(incident).append(a)
                open_incidents.remove(other)
                touched.pop(other.id, None)
                members.pop(other.id, None)
                db.delete(other)

        alert.incident_id = incident.id
        members_of(incident).append(alert)
        refresh_incident(incident, members_of(incident))
        touched[incident.id] = incident

    db.commit()
    return list(touched.values())


def set_incident_status(db: Session, incident: Incident, status: str) -> None:
    """Closing an incident closes its alerts with the same outcome."""
    incident.status = status
    if status in CLOSED_STATUSES:
        db.query(Alert).filter(Alert.incident_id == incident.id).update(
            {Alert.status: status}, synchronize_session=False)
