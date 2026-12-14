"""The real-time monitor reads only appended lines, like `tail -f`."""
import pytest

from backend.app.database.session import Base, engine, SessionLocal
from backend.app.models import Log
from backend.app.services.watchdog_monitor import LogFileHandler

Base.metadata.create_all(bind=engine)

FAIL = "2026-07-21T10:00:{s:02d} host sshd[1]: Failed password for root from 198.51.100.9 port 4{s:04d} ssh2\n"


def log_rows(filename):
    db = SessionLocal()
    try:
        return db.query(Log).filter(Log.filename == filename).count()
    finally:
        db.close()


@pytest.fixture
def handler(tmp_path):
    return LogFileHandler(loop=None, directory=str(tmp_path))


def append(path, text):
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def test_only_new_lines_are_stored(tmp_path, handler):
    path = tmp_path / "t1_auth.log"
    append(path, FAIL.format(s=1))
    handler.process_file(str(path))
    append(path, FAIL.format(s=2))
    handler.process_file(str(path))
    handler.process_file(str(path))          # spurious modify event: nothing new
    assert log_rows("t1_auth.log") == 2


def test_attack_spread_over_many_writes_is_detected_once(tmp_path, handler):
    path = tmp_path / "t2_auth.log"
    new_alerts = []
    for s in range(6):                        # one failed login per write
        append(path, FAIL.format(s=s))
        new_alerts += handler.process_file(str(path))
    brute = [a for a in new_alerts if a["attack_type"] == "SSH Brute Force"]
    assert len(brute) == 1


def test_partial_line_waits_for_newline(tmp_path, handler):
    path = tmp_path / "t3_auth.log"
    line = FAIL.format(s=3)
    append(path, line[:30])
    handler.process_file(str(path))
    assert log_rows("t3_auth.log") == 0
    append(path, line[30:])
    handler.process_file(str(path))
    assert log_rows("t3_auth.log") == 1


def test_existing_content_is_skipped_at_start(tmp_path):
    path = tmp_path / "t4_auth.log"
    append(path, FAIL.format(s=4) * 3)
    handler = LogFileHandler(loop=None, directory=str(tmp_path))  # starts after these lines
    handler.process_file(str(path))
    assert log_rows("t4_auth.log") == 0
    append(path, FAIL.format(s=5))
    handler.process_file(str(path))
    assert log_rows("t4_auth.log") == 1


def test_truncated_file_is_read_from_start(tmp_path, handler):
    path = tmp_path / "t5_auth.log"
    append(path, FAIL.format(s=6) * 3)
    handler.process_file(str(path))
    path.write_text(FAIL.format(s=7), encoding="utf-8")   # rotated / truncated
    handler.process_file(str(path))
    assert log_rows("t5_auth.log") == 4


def test_editor_temp_files_are_ignored(tmp_path, handler):
    path = tmp_path / ".t6_auth.log.swp"
    append(path, FAIL.format(s=8))
    assert handler.process_file(str(path)) == []
    assert log_rows(".t6_auth.log.swp") == 0


def test_apache_lines_use_the_access_parser(tmp_path, handler):
    path = tmp_path / "t7_access.log"
    append(path, '192.0.2.5 - - [21/Jul/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n')
    assert handler.process_file(str(path)) == []   # benign request: no alert
    db = SessionLocal()
    try:
        assert db.query(Log).filter(Log.filename == "t7_access.log").one().event_type == "WEB_REQUEST"
    finally:
        db.close()
