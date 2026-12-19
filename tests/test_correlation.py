import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.session import Base
from backend.app.database.migrate import add_missing_columns
from backend.app.models import Alert, Incident
from backend.app.services.correlation import correlate_new_alerts, set_incident_status
from backend.app.services.ingest import analyze_sample_logs


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def add(db, attack="SSH Brute Force", ip="198.51.100.1", ts="2026-07-21T10:00:00",
        tactic="Credential Access", severity="HIGH", user=None):
    a = Alert(timestamp=ts, source_ip=ip, severity=severity, attack_type=attack,
              description="test", log_source="test", status="OPEN", mitre_tactic=tactic,
              username=user)
    db.add(a)
    db.commit()
    return a


def incidents(db):
    return db.query(Incident).order_by(Incident.id).all()


def test_same_ip_close_in_time_is_one_incident(db):
    add(db, "Port Scan", ts="2026-07-21T10:00:00", tactic="Discovery")
    add(db, "SSH Brute Force", ts="2026-07-21T10:30:00")
    correlate_new_alerts(db)
    assert len(incidents(db)) == 1
    assert incidents(db)[0].alert_count == 2


def test_same_ip_hours_apart_is_two_incidents(db):
    add(db, ts="2026-07-21T08:00:00")
    add(db, ts="2026-07-21T13:00:00")
    correlate_new_alerts(db)
    assert len(incidents(db)) == 2


def test_different_ips_are_separate(db):
    add(db, ip="198.51.100.1")
    add(db, ip="198.51.100.2")
    correlate_new_alerts(db)
    assert len(incidents(db)) == 2


def test_targeted_account_does_not_link_attackers(db):
    # two attackers brute-forcing root: username is the target, not an actor
    add(db, ip="198.51.100.1", user=None)
    add(db, ip="203.0.113.9", user=None)
    correlate_new_alerts(db)
    assert len(incidents(db)) == 2


def test_acting_account_links_different_ips(db):
    add(db, "Off-Hours Login", ip="10.20.0.50", user="deploy", tactic="Defense Evasion")
    add(db, "Privilege Escalation", ip="localhost", user="deploy", tactic="Privilege Escalation",
        ts="2026-07-21T10:05:00")
    correlate_new_alerts(db)
    (inc,) = incidents(db)
    assert inc.alert_count == 2
    assert "user:deploy" in inc.entities


def test_bridging_alert_merges_incidents_and_keeps_notes(db):
    add(db, "SSH Brute Force", ip="192.0.2.77", ts="2026-07-21T03:00:00")
    add(db, "Off-Hours Login", ip="10.20.0.50", user="deploy", ts="2026-07-21T03:01:00", tactic="Defense Evasion")
    correlate_new_alerts(db)
    first, second = incidents(db)
    second.analyst_notes = "checked the deploy host"
    db.commit()

    # attacker logs in as deploy: links the attacker IP and the account
    add(db, "Impossible Travel", ip="192.0.2.77", user="deploy", ts="2026-07-21T03:02:00", tactic="Initial Access")
    correlate_new_alerts(db)
    (merged,) = incidents(db)
    assert merged.id == first.id
    assert merged.alert_count == 3
    assert "checked the deploy host" in merged.analyst_notes
    assert db.query(Alert).filter(Alert.incident_id != merged.id).count() == 0


def test_closed_incident_does_not_absorb_new_activity(db):
    add(db, ts="2026-07-21T10:00:00")
    correlate_new_alerts(db)
    (inc,) = incidents(db)
    set_incident_status(db, inc, "RESOLVED")
    db.commit()
    add(db, ts="2026-07-21T10:10:00")
    correlate_new_alerts(db)
    assert len(incidents(db)) == 2


def test_resolving_incident_resolves_its_alerts(db):
    add(db)
    add(db, ts="2026-07-21T10:01:00")
    correlate_new_alerts(db)
    set_incident_status(db, incidents(db)[0], "FALSE_POSITIVE")
    db.commit()
    assert {a.status for a in db.query(Alert).all()} == {"FALSE_POSITIVE"}


def test_multi_stage_escalates_to_critical_with_tactics_in_matrix_order(db):
    add(db, "Port Scan", severity="MEDIUM", tactic="Discovery", ts="2026-07-21T10:00:00")
    add(db, "SSH Brute Force", severity="MEDIUM", tactic="Credential Access", ts="2026-07-21T10:05:00")
    add(db, "Privilege Escalation", severity="MEDIUM", tactic="Privilege Escalation", ts="2026-07-21T10:10:00")
    correlate_new_alerts(db)
    (inc,) = incidents(db)
    assert inc.severity == "CRITICAL"
    assert inc.tactics == "Privilege Escalation,Credential Access,Discovery"
    assert inc.title.startswith("Multi-stage attack from 198.51.100.1")


def test_single_stage_keeps_worst_alert_severity(db):
    add(db, severity="LOW")
    add(db, severity="HIGH", ts="2026-07-21T10:01:00")
    correlate_new_alerts(db)
    assert incidents(db)[0].severity == "HIGH"


def test_alerts_without_entities_stay_separate(db):
    add(db, "IOC Signature Match", ip="N/A", tactic="Execution")
    add(db, "IOC Signature Match", ip="N/A", tactic="Execution")
    correlate_new_alerts(db)
    assert len(incidents(db)) == 2


def test_correlation_is_idempotent(db):
    add(db)
    assert len(correlate_new_alerts(db)) == 1
    assert correlate_new_alerts(db) == []
    assert len(incidents(db)) == 1


def test_sample_logs_become_one_incident_per_attacker(db):
    analyze_sample_logs(db)
    incs = incidents(db)
    # one per attacker IP, plus the backdoor-account alert: useradd logs name
    # neither an IP nor the acting account, so there is nothing to link it on
    attributed = [i for i in incs if i.entities]
    unattributed = [i for i in incs if not i.entities]
    assert len(attributed) == 6
    assert [i.title for i in unattributed] == ["Privileged User Has Been Created from unknown source"]
    takeover = next(i for i in incs if i.primary_ip == "192.0.2.77")
    assert takeover.severity == "CRITICAL"
    tactics = set(takeover.tactics.split(","))
    assert {"Discovery", "Credential Access", "Initial Access", "Privilege Escalation", "Execution"} <= tactics
    assert "user:deploy" in takeover.entities
    # every alert landed in exactly one incident
    assert db.query(Alert).filter(Alert.incident_id.is_(None)).count() == 0
    assert sum(i.alert_count for i in incs) == db.query(Alert).count()


def test_old_database_gets_new_columns():
    engine = create_engine("sqlite://", poolclass=StaticPool)
    with engine.begin() as conn:   # an alerts table from before incidents existed
        conn.execute(text("CREATE TABLE alerts (id INTEGER PRIMARY KEY, timestamp VARCHAR(50) NOT NULL, "
                          "severity VARCHAR(20) NOT NULL, attack_type VARCHAR(100) NOT NULL, "
                          "description TEXT NOT NULL, created_at DATETIME NOT NULL)"))
        conn.execute(text("INSERT INTO alerts (timestamp, severity, attack_type, description, created_at) "
                          "VALUES ('2026-01-01T00:00:00', 'LOW', 'x', 'kept', '2026-01-01 00:00:00')"))
    Base.metadata.create_all(bind=engine)
    added = add_missing_columns(engine, Base)
    assert "alerts.incident_id" in added and "alerts.username" in added
    cols = {c["name"] for c in inspect(engine).get_columns("alerts")}
    assert {"incident_id", "username", "mitre_tactic"} <= cols
    with engine.connect() as conn:
        assert conn.execute(text("SELECT description FROM alerts")).scalar() == "kept"
    assert add_missing_columns(engine, Base) == []


def test_new_required_column_is_refused_not_guessed():
    engine = create_engine("sqlite://", poolclass=StaticPool)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE alerts (id INTEGER PRIMARY KEY)"))
    with pytest.raises(RuntimeError, match="NOT NULL"):
        add_missing_columns(engine, Base)
