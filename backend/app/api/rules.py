"""Detection rule catalogue: the built-in Python detectors and the Sigma
rules loaded from SIGMA_RULES_DIR, with how often each has fired."""
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.auth.deps import require_role
from backend.app.database.session import get_db
from backend.app.detectors import sigma
from backend.app.detectors.engine import RULES
from backend.app.models.alert import Alert

router = APIRouter(prefix="/rules", tags=["Detection Rules"])

# name, what it looks for, (technique, tactic) — keys must match engine.RULES
BUILTIN_INFO = {
    "rule_brute_force": ("SSH Brute Force", "Many failed logins from one IP inside a time window.",
                         "T1110", "Credential Access"),
    "rule_password_spray": ("Password Spray", "Failed logins from one IP across many distinct accounts.",
                            "T1110.003", "Credential Access"),
    "rule_suspicious_ip": ("Suspicious IP Reputation", "Traffic from IPs on the local threat list.",
                           "T1071", "Command and Control"),
    "rule_sql_injection": ("SQL Injection", "SQL injection payloads in URL-decoded requests.",
                           "T1190", "Initial Access"),
    "rule_xss": ("Cross-Site Scripting", "Script injection payloads in URL-decoded requests.",
                 "T1190", "Initial Access"),
    "rule_command_injection": ("Command Injection", "Shell metacharacters and commands in request parameters.",
                               "T1059", "Execution"),
    "rule_webshell_upload": ("Web Shell Upload", "Uploads or requests of known web shell names and payloads.",
                             "T1505.003", "Persistence"),
    "rule_sensitive_file_access": ("Sensitive File Access", "Requests for /etc/passwd, .env, .git and similar files.",
                                   "T1083", "Discovery"),
    "rule_port_scan": ("Port Scan", "Many firewall-dropped packets from one IP inside a time window.",
                       "T1046", "Discovery"),
    "rule_suspicious_user_agent": ("Suspicious User Agent", "User agents of scanners such as sqlmap and nikto.",
                                   "T1071.001", "Command and Control"),
    "rule_privilege_escalation": ("Privilege Escalation", "sudo and su commands run by an account.",
                                  "T1548", "Privilege Escalation"),
    "rule_off_hours_login": ("Off-Hours Login", "Successful logins outside working hours.",
                             "T1078", "Defense Evasion"),
    "rule_activity_spike": ("Activity Spike", "A minute with many times the average log volume.",
                            "T1499", "Impact"),
    "rule_invalid_user_probe": ("Invalid User Probe", "Login attempts with accounts that do not exist.",
                                "T1087", "Discovery"),
    "rule_impossible_travel": ("Impossible Travel", "One account logging in from two IPs minutes apart.",
                               "T1078", "Initial Access"),
    "rule_ioc_match": ("IOC Signature Match", "Known malicious file hashes in log lines.",
                       "T1204", "Execution"),
}


def _hit_counts(db: Session) -> dict:
    rows = (db.query(Alert.rule_id, func.count(Alert.id), func.max(Alert.timestamp))
              .filter(Alert.rule_id.isnot(None)).group_by(Alert.rule_id).all())
    return {rid: (count, last) for rid, count, last in rows}


def _catalogue(db: Session) -> dict:
    hits = _hit_counts(db)
    ruleset = sigma.get_ruleset()

    builtin = []
    for fn in RULES:
        rid = f"builtin:{fn.__name__}"
        name, description, technique, tactic = BUILTIN_INFO.get(
            fn.__name__, (fn.__name__, "", None, None))
        count, last = hits.get(rid, (0, None))
        builtin.append({"rule_id": rid, "engine": "builtin", "title": name, "description": description,
                        "technique_id": technique, "tactic": tactic, "alert_count": count, "last_fired": last})

    loaded = []
    for r in ruleset.rules:
        rid = f"sigma:{r.id}"
        count, last = hits.get(rid, (0, None))
        loaded.append({
            "rule_id": rid, "engine": "sigma", "title": r.title, "description": r.description,
            "author": r.author, "level": r.level, "severity": r.severity, "status": r.status,
            "technique_id": r.technique_id, "tactic": r.tactic, "logsource": r.logsource,
            "path": r.path, "falsepositives": r.falsepositives, "alert_count": count, "last_fired": last,
        })

    return {
        "sigma_enabled": sigma.sigma_enabled(),
        "sigma_directory": ruleset.directory,
        "builtin": builtin,
        "sigma": loaded,
        "skipped": [{"path": s.path, "title": s.title, "reason": s.reason} for s in ruleset.skipped],
    }


@router.get("")
def list_rules(db: Session = Depends(get_db)):
    return _catalogue(db)


@router.post("/reload", dependencies=[Depends(require_role(["Admin"]))])
def reload_rules(db: Session = Depends(get_db)):
    """Re-read the Sigma rule directory, e.g. after dropping in new .yml files.
    Applies to logs analysed from now on; existing alerts are unchanged."""
    sigma.reload_ruleset()
    return _catalogue(db)
