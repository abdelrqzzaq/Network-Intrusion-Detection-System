"""Runs the original detector (legacy/nids_original.py) on packets and returns the detector name per alert."""
import contextlib
import io

from legacy import nids_original as original

NAMES = {"SYN ALERT": "scan", "ARP ALERT": "arp", "ICMP ALERT": "icmp", "DNS ALERT": "dns"}


def run_original(packets):
    for state in (original.syn_tracker, original.arp_table, original.icmp_tracker):
        state.clear()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        for p in packets:
            original.packet_callback(p)
    heads = (line.split(":")[0] for line in out.getvalue().splitlines())
    return [NAMES[h] for h in heads if h in NAMES]
