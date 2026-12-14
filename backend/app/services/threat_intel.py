"""
Threat intelligence enrichment for source IPs.

Every value returned here comes from a real lookup or is explicitly marked
unknown. Nothing is guessed: if no provider answers, reputation is "UNKNOWN"
and the score fields are None.

Providers:
  - ip-api.com     GeoIP / ASN / ISP (free, no key)
  - AbuseIPDB v2   abuse confidence score + report count (ABUSEIPDB_KEY)
  - VirusTotal v3  vendor verdict counts (VIRUSTOTAL_KEY)
"""

import os
import time
import ipaddress
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "").strip()
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_KEY", "").strip()
_PLACEHOLDER_KEYS = {"", "paste_your_key_here", "changeme"}

CACHE_TTL_SECONDS = 3600
_INTEL_CACHE: dict[str, tuple[float, dict]] = {}

# Thresholds used to turn provider numbers into a reputation label.
ABUSE_MALICIOUS = 50
ABUSE_SUSPICIOUS = 20
VT_MALICIOUS_ENGINES = 3


def _key_configured(key: str) -> bool:
    return key not in _PLACEHOLDER_KEYS


def _empty_result(ip: str) -> dict:
    return {
        "ip": ip,
        "is_internal": False,
        "country": None,
        "asn": None,
        "isp": None,
        "reputation": "UNKNOWN",
        "malicious_score": None,   # AbuseIPDB confidence 0-100
        "abuse_reports": None,
        "vt_malicious": None,      # number of VT engines flagging the IP
        "vt_suspicious": None,
        "sources": [],             # providers that actually answered
        "errors": [],
    }


def _lookup_geoip(ip: str, result: dict) -> None:
    try:
        res = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,message,country,as,isp"},
            timeout=3,
        )
        data = res.json()
        if data.get("status") == "success":
            result["country"] = data.get("country")
            result["asn"] = data.get("as")
            result["isp"] = data.get("isp")
            result["sources"].append("ip-api")
        else:
            result["errors"].append(f"ip-api: {data.get('message', 'lookup failed')}")
    except Exception as exc:
        result["errors"].append(f"ip-api: {exc}")


def _lookup_abuseipdb(ip: str, result: dict) -> None:
    try:
        res = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Accept": "application/json", "Key": ABUSEIPDB_KEY},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=4,
        )
        res.raise_for_status()
        data = res.json().get("data", {})
        result["malicious_score"] = data.get("abuseConfidenceScore")
        result["abuse_reports"] = data.get("totalReports")
        result["sources"].append("AbuseIPDB")
    except Exception as exc:
        result["errors"].append(f"AbuseIPDB: {exc}")


def _lookup_virustotal(ip: str, result: dict) -> None:
    try:
        res = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VIRUSTOTAL_KEY},
            timeout=4,
        )
        res.raise_for_status()
        stats = res.json()["data"]["attributes"].get("last_analysis_stats", {})
        result["vt_malicious"] = stats.get("malicious", 0)
        result["vt_suspicious"] = stats.get("suspicious", 0)
        result["sources"].append("VirusTotal")
    except Exception as exc:
        result["errors"].append(f"VirusTotal: {exc}")


def classify_reputation(result: dict) -> str:
    """Turn provider numbers into MALICIOUS / SUSPICIOUS / CLEAN / UNKNOWN."""
    abuse = result.get("malicious_score")
    vt_mal = result.get("vt_malicious")
    vt_sus = result.get("vt_suspicious")

    if abuse is None and vt_mal is None:
        return "UNKNOWN"  # no reputation provider answered
    if (abuse or 0) >= ABUSE_MALICIOUS or (vt_mal or 0) >= VT_MALICIOUS_ENGINES:
        return "MALICIOUS"
    if (abuse or 0) >= ABUSE_SUSPICIOUS or (vt_mal or 0) > 0 or (vt_sus or 0) > 0:
        return "SUSPICIOUS"
    return "CLEAN"


def get_threat_intel(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        result = _empty_result(ip)
        result["errors"].append("Not a valid IP address")
        return result

    if not addr.is_global:
        result = _empty_result(ip)
        result["is_internal"] = True
        result["reputation"] = "INTERNAL"
        return result

    cached = _INTEL_CACHE.get(ip)
    if cached and time.time() - cached[0] < CACHE_TTL_SECONDS:
        return cached[1]

    result = _empty_result(ip)
    _lookup_geoip(ip, result)
    if _key_configured(ABUSEIPDB_KEY):
        _lookup_abuseipdb(ip, result)
    if _key_configured(VIRUSTOTAL_KEY):
        _lookup_virustotal(ip, result)
    if not _key_configured(ABUSEIPDB_KEY) and not _key_configured(VIRUSTOTAL_KEY):
        result["errors"].append("No reputation API key configured (ABUSEIPDB_KEY / VIRUSTOTAL_KEY)")

    result["reputation"] = classify_reputation(result)
    _INTEL_CACHE[ip] = (time.time(), result)
    return result
