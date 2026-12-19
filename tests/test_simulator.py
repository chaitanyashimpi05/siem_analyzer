"""
End-to-end: simulator output -> real parsers -> detection engine.
Proves each scenario raises exactly the alerts it is meant to, and that
normal traffic raises none.
"""
import os
import pytest

from simulator.scenarios import Simulator, SCENARIOS, EXPECTED_ALERTS, background_noise, run
from simulator.__main__ import main as simulator_cli
from backend.app.utils.log_parsers import parse_log_file
from backend.app.services.ingest import detect_log_type, SAMPLES_DIR
from backend.app.detectors.engine import run_detection, RULES


def detect_dir(path):
    events = []
    for name in os.listdir(path):
        events += parse_log_file(os.path.join(path, name), detect_log_type(name))
    return events, run_detection(events)


def attack_types(alerts):
    return {a["attack_type"] for a in alerts}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_raises_exactly_expected_alerts(name, tmp_path):
    sim = Simulator(str(tmp_path), live=False, seed=1, echo=False)
    SCENARIOS[name](sim)
    _, alerts = detect_dir(tmp_path)
    assert attack_types(alerts) == EXPECTED_ALERTS[name]


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_background_noise_raises_no_alerts(seed, tmp_path):
    sim = Simulator(str(tmp_path), live=False, seed=seed, echo=False)
    background_noise(sim, events=60)
    events, alerts = detect_dir(tmp_path)
    assert len(events) > 60
    assert alerts == []


BUILTIN_RULE_IDS = {f"builtin:{fn.__name__}" for fn in RULES}
SIGMA_RULES_EXERCISED = 9    # distinct SigmaHQ rules the scenarios trigger


def rules_fired(alerts):
    builtin = {a["rule_id"] for a in alerts if a["rule_id"].startswith("builtin:")}
    sigma = {a["rule_id"] for a in alerts if a["rule_id"].startswith("sigma:")}
    return builtin, sigma


def test_full_run_covers_every_rule(tmp_path):
    sim = Simulator(str(tmp_path), live=False, seed=5, echo=False)
    run(sim, list(SCENARIOS))
    _, alerts = detect_dir(tmp_path)
    builtin, sigma = rules_fired(alerts)
    assert builtin == BUILTIN_RULE_IDS
    assert len(sigma) == SIGMA_RULES_EXERCISED


def test_every_generated_line_is_parsed_by_its_own_parser(tmp_path):
    """No line should fall through to the generic fallback parser, except
    the system/session lines that are informational by design."""
    sim = Simulator(str(tmp_path), live=False, seed=9, echo=False)
    run(sim, list(SCENARIOS))
    events, _ = detect_dir(tmp_path)
    fallback = [e for e in events if e.get("parser") == "generic"]
    for e in fallback:
        assert e.get("process") in ("sshd", "systemd", "clamd", "useradd"), e["raw"]


def test_attackers_use_documentation_ip_ranges(tmp_path):
    import ipaddress
    sim = Simulator(str(tmp_path), live=False, seed=3, echo=False)
    run(sim, list(SCENARIOS))
    doc_nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    events, _ = detect_dir(tmp_path)
    for e in events:
        if e["ip"] in ("N/A", "localhost"):
            continue
        assert any(ipaddress.ip_address(e["ip"]) in n for n in doc_nets), e["ip"]


def test_cli_instant_mode_writes_files(tmp_path, capsys):
    assert simulator_cli(["--instant", "--out", str(tmp_path), "--seed", "1", "-s", "brute-force"]) == 0
    assert (tmp_path / "auth.log").is_file()
    _, alerts = detect_dir(tmp_path)
    assert {"SSH Brute Force", "Password Spray"} <= attack_types(alerts)


def test_cli_fresh_removes_old_output(tmp_path):
    (tmp_path / "auth.log").write_text("old line\n")
    simulator_cli(["--instant", "--fresh", "--no-noise", "--out", str(tmp_path), "-s", "recon"])
    assert "old line" not in (tmp_path / "auth.log").read_text()


def test_bundled_samples_cover_every_rule():
    assert os.path.isdir(SAMPLES_DIR), "samples/ missing: run python -m simulator --instant --out samples"
    _, alerts = detect_dir(SAMPLES_DIR)
    builtin, sigma = rules_fired(alerts)
    assert builtin == BUILTIN_RULE_IDS
    assert len(sigma) == SIGMA_RULES_EXERCISED
