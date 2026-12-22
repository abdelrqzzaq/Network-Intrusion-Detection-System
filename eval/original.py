"""Runs the original detector (legacy/nids_original.py) and reads its printed alerts."""
import contextlib
import io
import re

from legacy import nids_original as original

DETECTORS = {"SYN": "scan", "ARP": "arp", "ICMP": "icmp", "DNS": "dns"}
# "ICMP UPDATE" lines are left out: they follow up an alert that was already counted.
ALERT = re.compile(r"^(SYN|ARP|ICMP|DNS) ALERT: .*?(?:from|for IP) ([0-9a-fA-F.:]+)", re.MULTILINE)


def run_original(packets):
    """[(time, detector, address named in the alert)]"""
    for state in (original.syn_tracker, original.arp_table, original.icmp_tracker):
        state.clear()
    alerts = []
    for pkt in packets:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            original.packet_callback(pkt)
        if out.tell():
            alerts += [(float(pkt.time), DETECTORS[kind], name.rstrip(":"))
                       for kind, name in ALERT.findall(out.getvalue())]
    return alerts
