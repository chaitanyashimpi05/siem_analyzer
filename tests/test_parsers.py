import pytest
from backend.app.utils.log_parsers import parse_log_text

def test_parse_authlog_failed_login():
    raw_log = "May  3 02:14:22 server sshd[1234]: Failed password for root from 10.20.30.40 port 22 ssh2"
    events = parse_log_text(raw_log, "auth")
    assert len(events) == 1
    assert events[0]["event_type"] == "FAILED_LOGIN"
    assert events[0]["ip"] == "10.20.30.40"
    assert events[0]["username"] == "root"

def test_parse_authlog_accepted_login():
    raw_log = "May  3 02:15:00 server sshd[1235]: Accepted password for alice from 192.168.1.50 port 22 ssh2"
    events = parse_log_text(raw_log, "auth")
    assert len(events) == 1
    assert events[0]["event_type"] == "SUCCESSFUL_LOGIN"
    assert events[0]["username"] == "alice"

def test_parse_apache_access_log():
    raw_log = '192.168.1.10 - admin [10/Oct/2000:13:55:36 -0700] "GET /admin.php HTTP/1.1" 200 2326'
    events = parse_log_text(raw_log, "apache")
    assert len(events) == 1
    assert events[0]["ip"] == "192.168.1.10"
    assert events[0]["url"] == "/admin.php"

def test_parse_json_log():
    raw_log = '{"timestamp": "2026-07-21T12:00:00", "source_ip": "1.2.3.4", "user": "bob", "event": "FAILED_LOGIN"}'
    events = parse_log_text(raw_log, "json")
    assert len(events) == 1
    assert events[0]["ip"] == "1.2.3.4"
    assert events[0]["username"] == "bob"


def test_apache_uses_the_logged_time():
    raw_log = '192.168.1.10 - - [10/Oct/2026:13:55:36 +0530] "GET / HTTP/1.1" 200 2326'
    assert parse_log_text(raw_log, "apache")[0]["timestamp"] == "2026-10-10T13:55:36"


def test_generic_parser_matches_status_words_not_digits():
    # "2000" and a byte count of 1200 must not turn a line into a "successful login"
    events = parse_log_text("backup job 2000 finished, wrote 1200 bytes", "generic")
    assert events[0]["event_type"] == "INFO"


def test_detect_log_type_from_filename():
    from backend.app.services.ingest import detect_log_type
    assert detect_log_type("auth.log") == "auth"
    assert detect_log_type("/var/log/secure") == "auth"
    assert detect_log_type("access.log.1") == "apache"
    assert detect_log_type("syslog") == "syslog"
    assert detect_log_type("events.jsonl") == "json"
    assert detect_log_type("notes.txt") == "generic"


def test_generic_parser_keeps_syslog_timestamp():
    line = "2026-07-21T03:10:00 host clamd[5]: /tmp/x: Eicar-Test-Signature FOUND"
    assert parse_log_text(line, "generic")[0]["timestamp"] == "2026-07-21T03:10:00"
