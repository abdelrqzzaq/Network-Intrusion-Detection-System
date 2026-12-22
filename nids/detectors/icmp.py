"""ICMP echo floods (T1498.001).

Signal: echo requests per source, and per target, in a short window. The target
count catches floods whose source addresses are spoofed. Pings from a source
that already has its own alert are left out of the target count, so one flood
raises one alert.

Evasion: stay under the rate, or flood with something other than echo requests.
"""
from itertools import count

from scapy.layers.inet import ICMP
from scapy.layers.inet6 import ICMPv6EchoRequest

from nids.alert import Finding
from nids.detectors import endpoints
from nids.state import Windows


class IcmpDetector:
    def __init__(self, config):
        self.cfg = config.icmp
        size = (self.cfg.window_seconds, config.engine.max_keys, config.engine.max_items_per_key)
        self.by_source = Windows(*size)
        self.by_target = Windows(*size)
        self.serial = count()  # makes every ping a distinct item

    def inspect(self, pkt, now):
        is_ping = ICMPv6EchoRequest in pkt or (ICMP in pkt and pkt[ICMP].type == 8)
        ends = endpoints(pkt)
        if not is_ping or ends is None:
            return
        src, dst = ends
        n = next(self.serial)
        sent = len(self.by_source.add(src, n, now))
        if sent >= self.cfg.per_source:
            yield self._finding("source_flood", src, src, dst, sent, "per_source")
            return
        received = len(self.by_target.add(dst, n, now))
        if received >= self.cfg.per_target:
            yield self._finding("target_flood", dst, "multiple", dst, received, "per_target")

    def _finding(self, kind, subject, source, target, observed, name):
        return Finding("icmp", kind, (subject,), "medium", source, target, "T1498.001", observed,
                       {"echo_requests_in_window": observed},
                       {"name": f"icmp.{name}", "value": getattr(self.cfg, name),
                        "window_seconds": self.cfg.window_seconds})
