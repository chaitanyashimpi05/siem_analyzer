"""
One positive (attack fires) and at least one negative (benign traffic stays
quiet) test per detection rule.
"""
import pytest
from backend.app.detectors import engine as eng
from backend.app.detectors.engine import run_detection, RULES


def ev(event_type="WEB_REQUEST", ip="203.0.113.10", user="alice",
       ts="2026-07-21T10:00:00", raw="", source="access.log"):
    return {"event_type": event_type, "ip": ip, "username": user,
            "timestamp": ts, "raw": raw, "source": source}


def web(raw, ip="203.0.113.10"):
    return ev(raw=raw, ip=ip)


def types(alerts):
    return {a["attack_type"] for a in alerts}


# ── generic engine behaviour ────────────────────────────────────────────────
def test_all_16_rules_registered():
    assert len(RULES) == 16


def test_every_alert_has_mitre_mapping():
    events = [ev("FAILED_LOGIN", user=f"u{i}") for i in range(6)]
    events.append(web("GET /?id=1 UNION SELECT password FROM users"))
    alerts = run_detection(events)
    assert alerts
    for a in alerts:
        assert a["mitre_technique_id"].startswith("T")
        assert a["mitre_tactic"]


def test_broken_rule_does_not_stop_others(monkeypatch):
    def boom(_):
        raise RuntimeError("bad rule")
    monkeypatch.setattr(eng, "RULES", [boom, eng.rule_privilege_escalation])
    alerts = eng.run_detection([ev("PRIVILEGE_ESCALATION")])
    assert types(alerts) == {"Privilege Escalation"}


def test_normal_browsing_produces_no_alerts():
    benign = [
        web('GET /index.html HTTP/1.1" 200 "Mozilla/5.0 (Windows NT 10.0)'),
        web('GET /products?category=shoes&sort=price HTTP/1.1" 200'),
        web('GET /movies/cast HTTP/1.1" 200'),
        web('GET /docs/select-a-plan-from-our-catalog HTTP/1.1" 200'),
        web('GET /blog/how-to-exec-a-script HTTP/1.1" 200'),
        web('GET /search?q=alerts+dashboard HTTP/1.1" 200'),
        ev("SUCCESSFUL_LOGIN", ts="2026-07-21T14:00:00", raw="Accepted password for alice"),
    ]
    assert run_detection(benign) == []


# ── 1. brute force ──────────────────────────────────────────────────────────
def test_brute_force_critical_at_threshold():
    alerts = eng.rule_brute_force([ev("FAILED_LOGIN") for _ in range(5)])
    assert alerts[0]["attack_type"] == "SSH Brute Force"
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["mitre_technique_id"] == "T1110.001"


def test_brute_force_medium_for_three_failures():
    alerts = eng.rule_brute_force([ev("FAILED_LOGIN") for _ in range(3)])
    assert alerts[0]["severity"] == "MEDIUM"


def test_brute_force_quiet_for_two_failures():
    assert eng.rule_brute_force([ev("FAILED_LOGIN") for _ in range(2)]) == []


def test_brute_force_needs_failures_close_together():
    # five typos spread over a working day are not an attack
    spread = [ev("FAILED_LOGIN", ts=f"2026-07-21T{h:02d}:00:00") for h in range(9, 14)]
    assert eng.rule_brute_force(spread) == []


def test_brute_force_finds_burst_inside_long_history():
    history = [ev("FAILED_LOGIN", ts=f"2026-07-21T{h:02d}:00:00") for h in range(1, 5)]
    burst = [ev("FAILED_LOGIN", ts=f"2026-07-21T12:00:{s:02d}") for s in range(5)]
    alerts = eng.rule_brute_force(history + burst)
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["timestamp"] == "2026-07-21T12:00:00"


def test_brute_force_counts_untimed_events_together():
    assert eng.rule_brute_force([ev("FAILED_LOGIN", ts="bad") for _ in range(5)])[0]["severity"] == "CRITICAL"


# ── 2. password spray ───────────────────────────────────────────────────────
def test_password_spray_four_users():
    alerts = eng.rule_password_spray([ev("FAILED_LOGIN", user=u) for u in "abcd"])
    assert types(alerts) == {"Password Spray"}


def test_password_spray_quiet_for_three_users():
    assert eng.rule_password_spray([ev("FAILED_LOGIN", user=u) for u in "abc"]) == []


# ── 3. suspicious ip ────────────────────────────────────────────────────────
def test_suspicious_ip_listed():
    alerts = eng.rule_suspicious_ip([ev(ip="185.220.101.1"), ev(ip="185.220.101.1")])
    assert len(alerts) == 1  # deduplicated per IP


def test_suspicious_ip_unlisted():
    assert eng.rule_suspicious_ip([ev(ip="8.8.8.8")]) == []


# ── 4. SQL injection ────────────────────────────────────────────────────────
@pytest.mark.parametrize("raw", [
    "GET /search?id=1 UNION SELECT username, password FROM users--",
    "GET /search?id=1%20UNION%20SELECT%20password%20FROM%20users",   # URL-encoded
    "GET /login?user=admin' OR '1'='1",
    "GET /login?user=admin%27%20OR%201=1--",
    "GET /item?id=1; DROP TABLE users",
    "GET /item?id=1 AND SLEEP(5)",
    "GET /item?id=1 AND 1=CAST((SELECT version()) AS int)",
    "GET /q?x=1 UNION ALL SELECT table_name FROM information_schema.tables",
])
def test_sql_injection_detected(raw):
    alerts = eng.rule_sql_injection([web(raw)])
    assert alerts and alerts[0]["mitre_technique_id"] == "T1190"


@pytest.mark.parametrize("raw", [
    "GET /movies/cast HTTP/1.1",
    "GET /docs/select-a-plan-from-our-catalog HTTP/1.1",
    "GET /blog/how-to-exec-a-script HTTP/1.1",
    "GET /changelog -- release notes --",
    "GET /union-station/select-seats HTTP/1.1",
])
def test_sql_injection_benign(raw):
    assert eng.rule_sql_injection([web(raw)]) == []


# ── 5. XSS ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("raw", [
    "POST /comment payload=<script>alert('XSS')</script>",
    "GET /q?x=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "GET /q?x=<img src=x onerror=alert(1)>",
])
def test_xss_detected(raw):
    assert types(eng.rule_xss([web(raw)])) == {"Cross-Site Scripting (XSS)"}


def test_xss_benign():
    assert eng.rule_xss([web("GET /help/alerts-and-notifications HTTP/1.1")]) == []


# ── 6. command injection ────────────────────────────────────────────────────
@pytest.mark.parametrize("raw", [
    "GET /ping?host=127.0.0.1;cat /etc/passwd",
    "GET /ping?host=127.0.0.1%3Bcat%20%2Fetc%2Fpasswd",
    "GET /ping?host=x && whoami",
    "GET /run?c=1 | id",
])
def test_command_injection_detected(raw):
    assert types(eng.rule_command_injection([web(raw)])) == {"Command Injection"}


def test_command_injection_benign():
    assert eng.rule_command_injection([web("GET /users/identity?id=5 HTTP/1.1")]) == []


# ── 7. web shell ────────────────────────────────────────────────────────────
def test_webshell_detected():
    alerts = eng.rule_webshell_upload([web("POST /uploads/c99.php HTTP/1.1 cmd=whoami shell")])
    assert types(alerts) == {"Web Shell Upload"}


@pytest.mark.parametrize("raw", [
    'GET /uploads/avatars/wso.php?cmd=id HTTP/1.1" 200',
    'GET /images/x.phtml HTTP/1.1" 200',
    'GET /c99.php HTTP/1.1" 200',
    'GET /admin/tools.aspx?exec=whoami HTTP/1.1" 200',
    'GET /uploads/a.php%3Fcmd%3Did HTTP/1.1" 200',
])
def test_webshell_access_patterns(raw):
    assert types(eng.rule_webshell_upload([web(raw)])) == {"Web Shell Upload"}


@pytest.mark.parametrize("raw", [
    'GET /index.php HTTP/1.1" 200',
    'GET /uploads/photo.jpg HTTP/1.1" 200',
    'GET /products.php?id=5 HTTP/1.1" 200',
    'GET /docs/shell-scripting-guide HTTP/1.1" 200',
])
def test_webshell_benign(raw):
    assert eng.rule_webshell_upload([web(raw)]) == []


def test_impossible_travel_ignores_unattributed_logins():
    assert eng.rule_impossible_travel([
        ev("SUCCESSFUL_LOGIN", user="unknown", ip="198.51.100.7", ts="2026-07-21T10:00:00"),
        ev("SUCCESSFUL_LOGIN", user="unknown", ip="203.0.113.99", ts="2026-07-21T10:05:00"),
    ]) == []


# ── 8. sensitive files ──────────────────────────────────────────────────────
@pytest.mark.parametrize("raw", ["GET /../../etc/passwd", "GET /.env", "GET /.git/config"])
def test_sensitive_file_detected(raw):
    assert types(eng.rule_sensitive_file_access([web(raw)])) == {"Sensitive File Access"}


def test_sensitive_file_benign():
    assert eng.rule_sensitive_file_access([web("GET /about HTTP/1.1")]) == []


# ── 9. port scan ────────────────────────────────────────────────────────────
def test_port_scan_detected():
    assert types(eng.rule_port_scan([ev("PACKET_DROPPED") for _ in range(5)])) == {"Port Scan"}


def test_port_scan_spread_out_is_ignored():
    drops = [ev("PACKET_DROPPED", ts=f"2026-07-21T10:{m:02d}:00") for m in range(0, 60, 10)]
    assert eng.rule_port_scan(drops) == []


def test_port_scan_below_threshold():
    assert eng.rule_port_scan([ev("PACKET_DROPPED") for _ in range(4)]) == []


# ── 10. user agent ──────────────────────────────────────────────────────────
def test_scanner_user_agent_detected():
    alerts = eng.rule_suspicious_user_agent([web('GET / HTTP/1.1" 200 "sqlmap/1.7.2"')] * 3)
    assert len(alerts) == 1


def test_browser_user_agent_benign():
    assert eng.rule_suspicious_user_agent([web('GET / "Mozilla/5.0 (X11; Linux x86_64)"')]) == []


# ── 11. privilege escalation ────────────────────────────────────────────────
def test_privilege_escalation_detected():
    assert types(eng.rule_privilege_escalation([ev("PRIVILEGE_ESCALATION")])) == {"Privilege Escalation"}


def test_privilege_escalation_benign():
    assert eng.rule_privilege_escalation([ev("SUCCESSFUL_LOGIN")]) == []


# ── 12. off-hours login ─────────────────────────────────────────────────────
def test_off_hours_login_detected():
    alerts = eng.rule_off_hours_login([ev("SUCCESSFUL_LOGIN", ts="2026-07-21T03:15:00")])
    assert types(alerts) == {"Off-Hours Login"}


@pytest.mark.parametrize("ts", ["2026-07-21T14:00:00", "2026-07-21T05:00:00", "not-a-time"])
def test_off_hours_login_benign(ts):
    assert eng.rule_off_hours_login([ev("SUCCESSFUL_LOGIN", ts=ts)]) == []


# ── 13. activity spike ──────────────────────────────────────────────────────
def test_activity_spike_detected():
    events = [ev(ts=f"2026-07-21T10:{m:02d}:00") for m in range(10)]
    events += [ev(ts="2026-07-21T10:30:00") for _ in range(30)]
    alerts = eng.rule_activity_spike(events)
    assert [a["timestamp"] for a in alerts] == ["2026-07-21 10:30:00"]


def test_activity_spike_names_top_source():
    events = [ev(ts=f"2026-07-21T10:{m:02d}:00") for m in range(10)]
    events += [ev(ip="203.0.113.200", ts="2026-07-21T10:30:00") for _ in range(30)]
    assert eng.rule_activity_spike(events)[0]["source_ip"] == "203.0.113.200"


def test_activity_spike_not_hidden_by_short_history():
    # only 3 quiet minutes before the flood: the spike must still be seen
    events = [ev(ts=f"2026-07-21T10:0{m}:00") for m in range(3) for _ in range(30)]
    events += [ev(ts="2026-07-21T10:05:00") for _ in range(200)]
    assert len(eng.rule_activity_spike(events)) == 1


def test_activity_spike_needs_baseline_and_volume():
    assert eng.rule_activity_spike([ev(ts="2026-07-21T10:00:00") for _ in range(100)]) == []
    tiny = [ev(ts=f"2026-07-21T10:0{m}:00") for m in range(5)] + [ev(ts="2026-07-21T10:09:00")] * 6
    assert eng.rule_activity_spike(tiny) == []


def test_activity_spike_flat_traffic():
    events = [ev(ts=f"2026-07-21T10:{m:02d}:00") for m in range(20) for _ in range(3)]
    assert eng.rule_activity_spike(events) == []


# ── 14. invalid user probe ──────────────────────────────────────────────────
def test_invalid_user_probe_deduplicated():
    alerts = eng.rule_invalid_user_probe([ev("INVALID_USER", user="oracle")] * 4)
    assert len(alerts) == 1


def test_invalid_user_probe_benign():
    assert eng.rule_invalid_user_probe([ev("FAILED_LOGIN")]) == []


# ── 15. impossible travel / concurrent logins ───────────────────────────────
def test_logins_from_two_ips_close_together():
    alerts = eng.rule_impossible_travel([
        ev("SUCCESSFUL_LOGIN", ip="198.51.100.7", ts="2026-07-21T10:00:00"),
        ev("SUCCESSFUL_LOGIN", ip="203.0.113.99", ts="2026-07-21T10:20:00"),
    ])
    assert types(alerts) == {"Impossible Travel"}


def test_logins_from_two_ips_far_apart_are_normal():
    # e.g. home in the morning, office in the afternoon
    assert eng.rule_impossible_travel([
        ev("SUCCESSFUL_LOGIN", ip="198.51.100.7", ts="2026-07-21T08:00:00"),
        ev("SUCCESSFUL_LOGIN", ip="203.0.113.99", ts="2026-07-21T15:00:00"),
    ]) == []


def test_logins_from_same_ip_are_normal():
    assert eng.rule_impossible_travel([
        ev("SUCCESSFUL_LOGIN", ts="2026-07-21T10:00:00"),
        ev("SUCCESSFUL_LOGIN", ts="2026-07-21T10:05:00"),
    ]) == []


# ── 16. IOC match ───────────────────────────────────────────────────────────
def test_ioc_eicar_hash_detected():
    raw = "AV scan: file.exe md5=44d88612fea8a8f36de82e1278abb02f"
    assert types(eng.rule_ioc_match([web(raw)])) == {"IOC Signature Match"}


def test_ioc_empty_file_hash_is_not_an_ioc():
    # SHA-256 of a zero-byte file appears in plenty of benign logs
    raw = "pkg: verified empty.txt sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert eng.rule_ioc_match([web(raw)]) == []
