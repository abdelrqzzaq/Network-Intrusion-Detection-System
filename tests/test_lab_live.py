"""Checks on the running lab: isolation first, then that the sensor sees the attacker."""
import json
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.lab
ROOT = Path(__file__).parent.parent


def inside(service, *command):
    return subprocess.run(["docker", "compose", "-f", str(ROOT / "lab/docker-compose.yml"), "exec", "-T", service, *command],
                          capture_output=True, text=True, timeout=60)


def connect(host, port):
    return f"import socket; socket.create_connection(({host!r}, {port}), 3)"


def test_attacker_can_reach_the_target():
    """Without this, the next test would also pass on a network that is simply broken."""
    assert inside("attacker", "python", "-c", connect("172.30.0.20", 80)).returncode == 0


@pytest.mark.parametrize("service", ["attacker", "client", "target"])
@pytest.mark.parametrize("host", ["1.1.1.1", "8.8.8.8"])
def test_no_container_can_reach_the_internet(service, host):
    result = inside(service, "python", "-c", connect(host, 443))
    assert result.returncode != 0
    assert "unreachable" in result.stderr or "timed out" in result.stderr


def test_attacker_cannot_resolve_internet_names():
    result = inside("attacker", "python", "-c", "import socket; print(socket.gethostbyname('example.com'))")
    assert result.returncode != 0 and "gaierror" in result.stderr


def test_attacker_has_no_default_route():
    result = inside("attacker", "ip", "route")
    assert "172.30.0.0/24" in result.stdout and "default" not in result.stdout


def test_attack_script_refuses_outside_target_in_the_real_container():
    result = inside("attacker", "python", "attack.py", "syn_scan", "--target", "1.1.1.1")
    assert result.returncode == 3 and "refusing" in result.stderr


def test_a_run_saves_a_capture_the_truth_and_live_alerts():
    from scapy.all import IP, TCP, rdpcap

    out = subprocess.run([str(ROOT / "lab/run.sh"), "syn_scan", "0"], capture_output=True, text=True, timeout=110)
    assert out.returncode == 0, out.stderr
    run = ROOT / out.stdout.split(":")[0].strip().splitlines()[-1]
    truth = json.loads((run / "truth.jsonl").read_text())
    ports = {p[TCP].dport for p in rdpcap(str(run / "capture.pcap"))
             if IP in p and TCP in p and p[IP].src == truth["source"] and truth["start"] <= p.time <= truth["end"]}
    assert len(ports) == truth["params"]["ports"]  # the sensor saw every probe
    log = (run / "nids.log").read_text()  # the live sensor must keep up with a fast scan
    assert "\nnids: 0 packets dropped by kernel" in log
    seen = int(log.split(" packets, ")[0].split()[-1])
    assert seen >= 0.99 * len(rdpcap(str(run / "capture.pcap")))
    alerts = [json.loads(line) for line in (run / "alerts.jsonl").read_text().splitlines()]
    assert ("vertical_syn", truth["source"]) in {(a["kind"], a["source"]) for a in alerts}
