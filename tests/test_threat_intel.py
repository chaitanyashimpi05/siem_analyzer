from unittest.mock import patch, MagicMock

import pytest
from backend.app.services import threat_intel
from backend.app.services.threat_intel import classify_reputation, get_threat_intel


@pytest.fixture(autouse=True)
def clear_cache():
    threat_intel._INTEL_CACHE.clear()
    yield
    threat_intel._INTEL_CACHE.clear()


def _resp(payload):
    r = MagicMock()
    r.json.return_value = payload
    r.raise_for_status.return_value = None
    return r


@pytest.mark.parametrize("abuse,vt_mal,vt_sus,expected", [
    (None, None, None, "UNKNOWN"),
    (0, None, None, "CLEAN"),
    (None, 0, 0, "CLEAN"),
    (25, None, None, "SUSPICIOUS"),
    (None, 1, 0, "SUSPICIOUS"),
    (None, 0, 2, "SUSPICIOUS"),
    (75, None, None, "MALICIOUS"),
    (0, 5, 0, "MALICIOUS"),
])
def test_classify_reputation(abuse, vt_mal, vt_sus, expected):
    result = {"malicious_score": abuse, "vt_malicious": vt_mal, "vt_suspicious": vt_sus}
    assert classify_reputation(result) == expected


@pytest.mark.parametrize("ip", ["10.0.0.5", "192.168.1.1", "127.0.0.1", "172.16.4.4"])
def test_private_ips_are_not_looked_up(ip):
    with patch.object(threat_intel.requests, "get") as mock_get:
        result = get_threat_intel(ip)
    mock_get.assert_not_called()
    assert result["reputation"] == "INTERNAL"
    assert result["is_internal"] is True


def test_invalid_ip_is_rejected_without_lookup():
    with patch.object(threat_intel.requests, "get") as mock_get:
        result = get_threat_intel("not-an-ip")
    mock_get.assert_not_called()
    assert result["reputation"] == "UNKNOWN"


def test_no_keys_means_unknown_not_guessed():
    geo = _resp({"status": "success", "country": "Germany", "as": "AS3320 DTAG", "isp": "Deutsche Telekom"})
    with patch.object(threat_intel, "ABUSEIPDB_KEY", ""), \
         patch.object(threat_intel, "VIRUSTOTAL_KEY", ""), \
         patch.object(threat_intel.requests, "get", return_value=geo):
        result = get_threat_intel("185.220.101.1")
    assert result["country"] == "Germany"
    assert result["asn"] == "AS3320 DTAG"
    assert result["reputation"] == "UNKNOWN"
    assert result["malicious_score"] is None
    assert result["sources"] == ["ip-api"]


def test_all_providers_combined():
    def fake_get(url, **kwargs):
        if "ip-api" in url:
            return _resp({"status": "success", "country": "Netherlands", "as": "AS1", "isp": "X"})
        if "abuseipdb" in url:
            return _resp({"data": {"abuseConfidenceScore": 100, "totalReports": 900}})
        if "virustotal" in url:
            return _resp({"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 1}}}})
        raise AssertionError(url)

    with patch.object(threat_intel, "ABUSEIPDB_KEY", "k1"), \
         patch.object(threat_intel, "VIRUSTOTAL_KEY", "k2"), \
         patch.object(threat_intel.requests, "get", side_effect=fake_get):
        result = get_threat_intel("8.8.4.4")
    assert result["reputation"] == "MALICIOUS"
    assert result["malicious_score"] == 100
    assert result["abuse_reports"] == 900
    assert result["vt_malicious"] == 12
    assert set(result["sources"]) == {"ip-api", "AbuseIPDB", "VirusTotal"}


def test_provider_failure_is_reported_not_hidden():
    with patch.object(threat_intel, "ABUSEIPDB_KEY", ""), \
         patch.object(threat_intel, "VIRUSTOTAL_KEY", ""), \
         patch.object(threat_intel.requests, "get", side_effect=TimeoutError("timed out")):
        result = get_threat_intel("1.1.1.1")
    assert result["country"] is None
    assert result["reputation"] == "UNKNOWN"
    assert any("ip-api" in e for e in result["errors"])
