"""Reads captures and runs either detector on them."""
import json
from pathlib import Path

from scapy.all import PcapReader

from eval.original import run_original
from eval.score import Attack, Seen
from nids.engine import DETECTORS, analyse

CAPTURES = Path(__file__).with_name("captures")


def names(which):
    """Capture names in a set, in the order of its plan file."""
    lines = (CAPTURES / f"{which}.txt").read_text().splitlines()
    return [line.split()[0] for line in lines if line and not line.startswith("#")]


def packets(path):
    with PcapReader(str(path)) as reader:
        return list(reader)


def truth(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def attack(record):
    label = f"{record['scenario']} {json.dumps(record['params'])}"
    return Attack(record["detector"], record["start"], record["end"], frozenset(record["alert_must_name"]), label)


def new_alerts(pkts, config, detectors=DETECTORS):
    return [Seen(a.detector, a.time, a.last_seen, frozenset({a.source, a.target}), a.kind)
            for a in analyse(pkts, config, detectors)]


def old_alerts(pkts):
    return [Seen(detector, time, time, frozenset({name})) for time, detector, name in run_original(pkts)]
