"""Feeds packets to the detectors and turns their findings into one alert per incident."""
import sys
from collections import OrderedDict
from dataclasses import replace

from nids.alert import Alert
from nids.detectors.arp import ArpDetector
from nids.detectors.dns import DnsDetector
from nids.detectors.icmp import IcmpDetector
from nids.detectors.scan import ScanDetector

DETECTORS = (ScanDetector, ArpDetector, IcmpDetector, DnsDetector)


class Engine:
    """Calls `emit(alert)` when an incident opens, escalates or closes.

    The only clock is the packets' own timestamps, so a capture always gives the
    same alerts. It also means time stands still while no packets arrive.
    """

    def __init__(self, config, emit, detectors=DETECTORS):
        self.config, self.emit, self.kinds = config, emit, detectors
        self.packets = self.errors = 0
        self._start(None)

    def _start(self, clock):
        self.clock = clock
        self.detectors = [make(self.config) for make in self.kinds]
        self.open = OrderedDict()  # incident key -> alert, least recently active first

    def process(self, pkt):
        self.packets += 1
        now = float(pkt.time)
        if self.clock is not None and now < self.clock - self.config.engine.clock_reset_seconds:
            self.finish()
            self._start(now)
        self.clock = now = now if self.clock is None else max(now, self.clock)

        while self.open and next(iter(self.open.values())).last_seen <= now - self.config.engine.incident_quiet_seconds:
            self._close_oldest()
        for detector in self.detectors:
            try:
                findings = list(detector.inspect(pkt, now))
            except Exception as error:  # a malformed packet must not switch the sensor off
                self.errors += 1
                if self.errors == 1:
                    print(f"nids: {type(detector).__name__} failed on packet {self.packets}: {error!r}", file=sys.stderr)
                continue
            for finding in findings:
                self._record(finding, now)

    def finish(self):
        """Close every open incident. Call once the traffic ends."""
        while self.open:
            self._close_oldest()

    def _record(self, finding, now):
        key = (finding.detector, finding.kind, finding.subject)
        alert = self.open.get(key)
        if alert is None:
            alert = self.open[key] = Alert.from_finding(finding, now)
            self.emit(replace(alert))
            if len(self.open) > self.config.engine.max_open_incidents:
                self._close_oldest()
            return
        self.open.move_to_end(key)
        alert.count += 1
        alert.last_seen = now
        alert.evidence = finding.evidence
        if finding.severity == "high" and alert.severity != "high":
            alert.severity, alert.threshold, alert.status = "high", finding.threshold, "escalated"
            self.emit(replace(alert))

    def _close_oldest(self):
        _, alert = self.open.popitem(last=False)
        alert.status = "closed"
        self.emit(replace(alert))


def analyse(packets, config, detectors=DETECTORS):
    """Final state of every incident in some packets, in the order they were raised."""
    alerts = {}
    engine = Engine(config, lambda a: alerts.__setitem__(a.id, a), detectors)
    for pkt in packets:
        engine.process(pkt)
    engine.finish()
    if engine.errors:
        raise RuntimeError(f"{engine.errors} detector errors")
    return list(alerts.values())
