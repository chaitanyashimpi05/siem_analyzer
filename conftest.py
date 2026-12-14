import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

# Point the app at a throwaway database and a fixed test secret *before* any
# backend module is imported, so tests never touch the real siem.db.
_TEST_DB = os.path.join(tempfile.mkdtemp(prefix="siem_test_"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB}"
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["ABUSEIPDB_KEY"] = ""
os.environ["VIRUSTOTAL_KEY"] = ""
