"""Port scans (T1046).

Signals
  vertical    distinct ports one source tries on one target
  horizontal  hosts one source fails to reach on one port
  null, xmas, fin   flag patterns normal TCP does not send

Why ports and not SYNs: 200 connections to port 443 are 200 SYNs but one port.
A scan is about variety, not volume.

Evasion: stay just under the limit per minute, split the scan across sources,
use an ACK or UDP scan, or sweep only hosts that will answer.
"""
from collections import OrderedDict
from itertools import islice

from scapy.layers.inet import TCP

from nids.alert import Finding
from nids.detectors import endpoints
from nids.state import Windows

FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32
CLASSIC_FLAGS = 0x3F  # leaves out the ECN bits, which would otherwise hide a scan


def _unusual_flags(flags):
    if flags == 0:
        return "null"
    if flags & FIN and not flags & (SYN | RST | ACK):
        return "xmas" if flags & PSH and flags & URG else "fin"
    return None


class ScanDetector:
    def __init__(self, config):
        self.cfg = config.scan
        size = (self.cfg.window_seconds, config.engine.max_keys, config.engine.max_items_per_key)
        self.ports = Windows(*size)         # (kind, source, target) -> ports
        self.failed_hosts = Windows(*size)  # (source, port) -> hosts
        self.pending = OrderedDict()        # (client, port, server, port) -> time of first SYN
        self.connections = OrderedDict()    # same key -> time of SYN-ACK

    def inspect(self, pkt, now):
        yield from self._unanswered(now)
        ends = endpoints(pkt)
        if ends is None or TCP not in pkt:
            return
        src, dst = ends
        tcp = pkt[TCP]
        flags = int(tcp.flags) & CLASSIC_FLAGS
        sent = (src, tcp.sport, dst, tcp.dport)
        answered = (dst, tcp.dport, src, tcp.sport)

        if flags & SYN and not flags & ACK:
            self.pending.setdefault(sent, now)
            self._trim(self.pending)
            yield from self._probe("syn", src, dst, tcp.dport, now)
        elif flags & SYN:
            if self.pending.pop(answered, None) is not None:
                self.connections[answered] = now
                self.connections.move_to_end(answered)
                self._trim(self.connections)
        elif flags & RST:
            if self.pending.pop(answered, None) is not None:
                yield from self._failed(client=dst, server=src, port=tcp.sport, now=now)
        else:
            kind = _unusual_flags(flags)
            known = sent in self.connections or answered in self.connections
            if kind and not (kind == "fin" and known):
                yield from self._probe(kind, src, dst, tcp.dport, now)

    def _trim(self, table):
        if len(table) > self.cfg.max_connections:
            table.popitem(last=False)

    def _unanswered(self, now):
        while self.connections and next(iter(self.connections.values())) <= now - self.cfg.connection_ttl_seconds:
            self.connections.popitem(last=False)
        while self.pending and next(iter(self.pending.values())) <= now - self.cfg.answer_timeout_seconds:
            (client, _, server, port), _ = self.pending.popitem(last=False)
            yield from self._failed(client, server, port, now)

    def _probe(self, kind, src, dst, port, now):
        window = self.ports.add((kind, src, dst), port, now)
        name = "vertical_ports" if kind == "syn" else "stealth_ports"
        limit = getattr(self.cfg, name)
        if len(window) >= limit:
            yield Finding(
                "scan", f"vertical_{kind}", (src, dst), "medium", src, dst, "T1046", len(window),
                {"distinct_ports_in_window": len(window), "sample_ports": list(islice(window.items, 10))},
                {"name": f"scan.{name}", "value": limit, "window_seconds": self.cfg.window_seconds})

    def _failed(self, client, server, port, now):
        window = self.failed_hosts.add((client, port), server, now)
        limit = self.cfg.horizontal_hosts
        if len(window) >= limit:
            yield Finding(
                "scan", "horizontal", (client, port), "medium", client, f"*:{port}", "T1046", len(window),
                {"failed_hosts_in_window": len(window), "sample_hosts": list(islice(window.items, 10))},
                {"name": "scan.horizontal_hosts", "value": limit, "window_seconds": self.cfg.window_seconds})
