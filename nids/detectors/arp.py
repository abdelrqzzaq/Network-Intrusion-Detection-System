"""ARP cache poisoning (T1557.002).

Signal: an IP address is claimed by a different MAC than before. Requests are
checked as well as replies, because hosts learn addresses from both. Several
changes in a short time mean two hosts are fighting over the address, which
raises the severity.

Evasion: poison the address before the sensor starts (pin the gateway to stop
this), or send the forged ARP where the sensor can't see it.
"""
from collections import OrderedDict

from scapy.layers.l2 import ARP

from nids.alert import Finding
from nids.state import Windows


class ArpDetector:
    def __init__(self, config):
        self.cfg = config.arp
        self.max_keys = config.engine.max_keys
        self.pinned = {ip: mac.lower() for ip, mac in self.cfg.pinned.items()}
        self.table = OrderedDict()  # ip -> (mac, last seen), least recently seen first
        self.changes = Windows(self.cfg.flip_window_seconds, self.max_keys, config.engine.max_items_per_key)

    def inspect(self, pkt, now):
        if ARP not in pkt or pkt[ARP].op not in (1, 2):
            return
        ip, mac = pkt[ARP].psrc, str(pkt[ARP].hwsrc).lower()
        if ip == "0.0.0.0":  # an address probe claims nothing
            return

        if ip in self.pinned:
            if mac != self.pinned[ip]:
                yield self._finding("pinned_mismatch", ip, mac, self.pinned[ip], "high", 1,
                                    {"name": "arp.pinned", "value": self.pinned[ip]})
            return

        while self.table and next(iter(self.table.values()))[1] <= now - self.cfg.table_ttl_seconds:
            self.table.popitem(last=False)
        known = self.table.pop(ip, (mac, now))[0]
        self.table[ip] = (mac, now)
        if len(self.table) > self.max_keys:
            self.table.popitem(last=False)
        if mac != known:
            flips = len(self.changes.add(ip, now, now))
            limit = self.cfg.flips_for_high
            yield self._finding(
                "mac_change", ip, mac, known, "high" if flips >= limit else "medium", flips,
                {"name": "arp.flips_for_high", "value": limit, "window_seconds": self.cfg.flip_window_seconds}
                if flips >= limit else {"name": "any MAC change", "value": 1})

    def _finding(self, kind, ip, mac, previous, severity, observed, threshold):
        return Finding("arp", kind, (ip,), severity, mac, ip, "T1557.002", observed,
                       {"ip": ip, "previous_mac": previous, "new_mac": mac, "changes_in_window": observed},
                       threshold)
