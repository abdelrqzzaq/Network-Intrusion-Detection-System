"""Alert lifecycle, packet time, memory limits and configuration."""
import json
import re
from datetime import datetime

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP

from nids import config
from nids.engine import Engine, analyse
from nids.state import Windows
from scenarios import CLIENT, T0, port_scan, wire

CFG = config.load()


def test_incident_lifecycle_and_count():
    lines = []
    engine = Engine(CFG, lines.append)
    for p in port_scan("S", 1000):
        engine.process(p)
    engine.finish()
    assert [(a.status, a.count) for a in lines] == [("open", CFG.scan.vertical_ports), ("closed", 1000)]
    assert lines[0].id == lines[1].id


def test_a_second_scan_after_a_quiet_minute_is_a_new_incident():
    later = port_scan("S", 30)
    for p in later:
        p.time += 300
    assert len(analyse(port_scan("S", 30) + later, CFG)) == 2


def test_alert_uses_packet_time():
    alert = analyse(port_scan("S", 30, gap=1), CFG)[0]
    data = json.loads(alert.to_json())
    limit = CFG.scan.vertical_ports
    raised = datetime.fromisoformat(data["time"]).timestamp()
    assert raised == T0 + limit - 1  # one port a second, so the last one needed arrives then
    assert data["threshold"] == {"name": "scan.vertical_ports", "value": limit, "window_seconds": 60}
    assert data["attack_id"] == "T1046"


def test_slightly_reordered_packets_are_fine():
    pkts = port_scan("S", 100)
    pkts[10], pkts[60] = pkts[60], pkts[10]
    assert len(analyse(pkts, CFG)) == 1


def test_large_jump_back_starts_fresh():
    early = port_scan("S", 30)
    for p in early:
        p.time -= 10_000
    assert len(analyse(port_scan("S", 30) + early, CFG)) == 2


def test_spoofed_sources_cannot_fill_memory():
    windows = Windows(seconds=60, max_keys=100, max_items=10)
    for i in range(5000):
        windows.add(i, 0, now=0)
        windows.add("busy", i, now=0)
    assert len(windows.by_key) == 100
    assert len(windows.by_key["busy"]) == 10


def test_old_state_expires():
    windows = Windows(seconds=60, max_keys=100, max_items=10)
    for i in range(50):
        windows.add(i, 0, now=0)
    windows.add("new", 0, now=60)
    assert list(windows.by_key) == ["new"]


def test_syn_flood_state_is_capped():
    override = CFG.scan.__class__(**{**CFG.scan.__dict__, "max_connections": 50})
    engine = Engine(CFG.__class__(**{**CFG.__dict__, "scan": override}), lambda a: None)
    for i in range(500):
        engine.process(wire(IP(src=f"198.18.{i // 250}.{i % 250 + 1}", dst="10.10.0.20") / TCP(dport=80, flags="S"), 0))
    assert len(engine.detectors[0].pending) == 50


def test_detector_error_does_not_stop_the_sensor(capsys):
    lines = []
    engine = Engine(CFG, lines.append)

    class Broken:
        def inspect(self, pkt, now):
            raise ValueError("bad packet")

    engine.detectors.insert(0, Broken())
    for p in port_scan("S", 30):
        engine.process(p)
    assert engine.errors == 60 and len(lines) == 1
    assert "Broken failed on packet 1" in capsys.readouterr().err


def test_hostile_dns_names_cannot_break_the_output():
    names = [b"%032x\n{\"id\":1}\xff" % (i * 0x9E3779B97F4A7C15F39CC0605CEDC835 % 2**128) for i in range(1, 100)]
    pkts = [wire(IP(src=CLIENT, dst="10.10.0.53") / UDP(dport=53)
                 / DNS(qd=DNSQR(qname=n + b".example.com")), i * 0.1) for i, n in enumerate(names)]
    alerts = analyse(pkts, CFG)
    assert len(alerts) == 1
    text = alerts[0].to_json()
    assert "\n" not in text and text.isascii() and json.loads(text)["target"] == "example.com"


# --- configuration ---

def test_every_threshold_has_a_reason():
    settings = [line for line in config.DEFAULTS.read_text(encoding="utf-8").splitlines()
                if re.match(r"\w+ *=", line)]
    assert len(settings) > 15
    assert [line for line in settings if not re.search(r"# .{20,}", line)] == []


def test_override_changes_only_what_it_names(tmp_path):
    path = tmp_path / "my.toml"
    path.write_text("[scan]\nvertical_ports = 40\n")
    cfg = config.load(path)
    assert cfg.scan.vertical_ports == 40 and cfg.scan.stealth_ports == CFG.scan.stealth_ports
    assert analyse(port_scan("S", 30), cfg) == []


@pytest.mark.parametrize("text", ["[scan]\nvertcal_ports = 3", "[sacn]\nx = 1", "[scan]\nvertical_ports = 0",
                                  "[scan]\nvertical_ports = 'many'", "not toml"])
def test_bad_config_is_rejected(tmp_path, text):
    path = tmp_path / "bad.toml"
    path.write_text(text)
    with pytest.raises(ValueError):
        config.load(path)
