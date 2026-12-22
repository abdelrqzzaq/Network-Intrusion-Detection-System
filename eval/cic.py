"""Scores both detectors on CIC-IDS2017. Get the files first: eval/CIC-IDS2017.md.

    python -m eval.cic prepare ~/cic      keep only the packets the detectors use
    python -m eval.cic score ~/cic        write eval/results/cic.md and cic.json
"""
import argparse
import gzip
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from multiprocessing import Pool
from pathlib import Path

from scapy.all import PcapReader

from eval import captures
from eval.score import Attack, Run, score
from nids import config
from nids.detectors.arp import ArpDetector
from nids.detectors.dns import DnsDetector
from nids.detectors.icmp import IcmpDetector
from nids.detectors.scan import ScanDetector

# Drops plain TCP data and ACK packets, and UDP other than DNS. No detector looks at either,
# so the alerts are the same (tests/test_eval.py checks this) and the files are far smaller.
USEFUL = "not (ip and tcp and tcp[13] & 0x17 = 0x10 and not port 53) and not (udp and not port 53)"
DAYS = {"monday": "Monday-WorkingHours.pcap", "friday": "Friday-WorkingHours.pcap"}
# The schedule is in local time: Fredericton in July is UTC-3.
LOCAL = timezone(timedelta(hours=-3))
ATTACKER = frozenset({"172.16.0.1"})  # the attacker's address after the firewall's NAT

# Friday 7 July 2017, from https://www.unb.ca/cic/datasets/ids-2017.html
FIREWALL_ON = ["13:55-13:57", "13:58-14:00", "14:01-14:04", "14:05-14:07", "14:08-14:10", "14:11-14:13",
               "14:14-14:16", "14:17-14:19", "14:20-14:21", "14:22-14:24", "14:33-14:33", "14:35-14:35"]
FIREWALL_OFF = {"sS": "14:51-14:53", "sT": "14:54-14:56", "sF": "14:57-14:59", "sX": "15:00-15:02",
                "sN": "15:03-15:05", "sP": "15:06-15:07", "sV": "15:08-15:10", "sU": "15:11-15:12",
                "sO": "15:13-15:15", "sA": "15:16-15:18", "sW": "15:19-15:21", "sR": "15:22-15:24",
                "sL": "15:25-15:25", "sI": "15:26-15:27", "b": "15:28-15:29"}


def scans():
    """The published port-scan windows. Times are to the minute, so each end minute is included in full."""
    windows = [(f"firewall on, {w}", w) for w in FIREWALL_ON]
    windows += [(f"nmap -{flag}, {w}", w) for flag, w in FIREWALL_OFF.items()]
    found = []
    for label, window in windows:
        start, end = (datetime(2017, 7, 7, *map(int, t.split(":")), tzinfo=LOCAL).timestamp() for t in window.split("-"))
        found.append(Attack("scan", start, end + 59, ATTACKER, label))
    return found


def _prepare(job):
    source, target = job
    with subprocess.Popen(["tcpdump", "-n", "-r", str(source), "-w", "-", USEFUL], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as dump, gzip.open(target, "wb", 1) as out:
        shutil.copyfileobj(dump.stdout, out, 1 << 20)
    if dump.returncode:
        raise SystemExit(f"tcpdump failed on {source}")


def _examine(job):
    """One detector on one day. Reads the file as a stream, because it is too big to hold."""
    path, part = job
    span = []

    def stream():
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                if not span:
                    span.append(float(pkt.time))
                last = float(pkt.time)
                yield pkt
            span.append(last)

    if part == "old":
        alerts = captures.old_alerts(stream())
    else:
        alerts = captures.new_alerts(stream(), config.load(), PARTS[part])
    return path.name, part, alerts, span


PARTS = {"scan": (ScanDetector,), "rest": (ArpDetector, IcmpDetector, DnsDetector)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=["prepare", "score"])
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    small = {day: args.folder / f"{day}-useful.pcap.gz" for day in DAYS}
    with Pool() as pool:
        if args.step == "prepare":
            pool.map(_prepare, [(args.folder / name, small[day]) for day, name in DAYS.items()])
            return
        found = pool.map(_examine, [(small[day], part) for day in DAYS for part in ("old", *PARTS)], chunksize=1)

    result = {}
    for version, parts in (("old", ("old",)), ("new", tuple(PARTS))):
        runs = []
        for day, path in small.items():
            mine = [f for f in found if f[0] == path.name and f[1] in parts]
            start, end = mine[0][3]
            alerts = [a for f in mine for a in f[2]]
            if day == "friday":  # only the port-scan part of the day is scored
                first, last = scans()[0].start, scans()[-1].end
                alerts = [a for a in alerts if a.end >= first and a.start <= last]
            runs.append(Run(day, (end - start) / 3600, scans() if day == "friday" else [], alerts))
        detectors = {d: score(runs[:1], d).summary()["false_alerts_per_hour"] for d in ("scan", "arp", "icmp", "dns")}
        friday = score(runs[1:], "scan").summary()
        monday = score(runs[:1]).summary()
        kinds = {}
        for alert in runs[0].alerts:
            kinds[alert.kind or alert.detector] = kinds.get(alert.kind or alert.detector, 0) + 1
        result[version] = {"friday_scans": friday, "monday_hours": monday["normal_hours"],
                           "monday_false_alerts": monday["normal_false_alerts"],
                           "monday_false_alerts_per_hour": monday["false_alerts_per_hour"],
                           "monday_by_detector": detectors, "monday_by_kind": kinds}
    folder = Path(__file__).with_name("results")
    (folder / "cic.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    (folder / "cic.md").write_text(report(result), encoding="utf-8", newline="\n")
    print(report(result))


def report(result):
    old, new = result["old"], result["new"]
    percent = lambda s, m: "n/a" if s["friday_scans"][m] is None else f"{s['friday_scans'][m]:.0%}"
    lines = ["# CIC-IDS2017 results", "",
             "Made by `make eval-cic`. Do not edit. How to get the data: [`eval/CIC-IDS2017.md`](../CIC-IDS2017.md).", "",
             "| Measure | Before | After |", "|---|---:|---:|",
             f"| Friday: port-scan windows caught, of {new['friday_scans']['attacks']} "
             f"| {old['friday_scans']['caught']} ({percent(old, 'recall')}) | {new['friday_scans']['caught']} ({percent(new, 'recall')}) |",
             f"| Friday afternoon: scan alerts that were real | {percent(old, 'precision')} | {percent(new, 'precision')} |",
             f"| Friday: alerts per window caught | {old['friday_scans']['alerts_per_caught_attack'] or 0:,.1f} "
             f"| {new['friday_scans']['alerts_per_caught_attack'] or 0:,.1f} |",
             f"| Monday: false alerts in {new['monday_hours']:.1f} hours of normal traffic "
             f"| {old['monday_false_alerts']:,} | {new['monday_false_alerts']:,} |",
             f"| Monday: false alerts per hour | {old['monday_false_alerts_per_hour']:,.1f} | {new['monday_false_alerts_per_hour']:,.1f} |",
             "", "Monday false alerts by kind, after: "
             + (", ".join(f"{k} {v}" for k, v in sorted(new["monday_by_kind"].items(), key=lambda i: -i[1])) or "none") + ".",
             "", "## Scan windows still missed", ""]
    return "\n".join(lines + ([f"- {m.split(': ', 1)[1]}" for m in new["friday_scans"]["missed"]] or ["None."])) + "\n"


if __name__ == "__main__":
    main()
