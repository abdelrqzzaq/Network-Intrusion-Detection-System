"""Which thresholds to try, and the rule for choosing one. See eval/README.md."""
from dataclasses import dataclass, replace
from itertools import product

from nids import config
from nids.detectors.dns import DnsDetector
from nids.detectors.icmp import IcmpDetector
from nids.detectors.scan import ScanDetector
from nids.engine import analyse

MAX_FALSE_ALERTS_PER_HOUR = 1


@dataclass(frozen=True)
class Sweep:
    section: str
    settings: dict      # setting name -> values to try
    detector: type
    kinds: tuple        # alert kinds this threshold controls
    applies: object     # which ground-truth records it should catch

    @property
    def points(self):
        return [dict(zip(self.settings, values)) for values in product(*self.settings.values())]

    def config(self, base, point):
        return replace(base, **{self.section: replace(getattr(base, self.section), **point)})


SWEEPS = {
    "SYN scan: ports": Sweep(
        "scan", {"vertical_ports": [5, 8, 10, 12, 15, 18, 20, 25, 30, 40, 60, 100]}, ScanDetector, ("vertical_syn",),
        lambda t: t["scenario"] in ("syn_scan", "slow_scan")),
    "FIN, NULL, Xmas scan: ports": Sweep(
        "scan", {"stealth_ports": [1, 2, 3, 5, 8, 10, 20, 50, 100]}, ScanDetector,
        ("vertical_fin", "vertical_null", "vertical_xmas"),
        lambda t: t["scenario"] in ("fin_scan", "null_scan", "xmas_scan")),
    "Ping flood: pings per source": Sweep(
        "icmp", {"per_source": [10, 20, 30, 40, 50, 60, 80, 100, 150, 200, 400]}, IcmpDetector, ("source_flood",),
        lambda t: t["scenario"] == "icmp_flood" and not t["params"]["spoofed"]),
    "Spoofed flood: pings per target": Sweep(
        "icmp", {"per_target": [10, 20, 30, 40, 50, 60, 80, 100, 150, 200, 400]}, IcmpDetector, ("target_flood",),
        lambda t: t["scenario"] == "icmp_flood" and t["params"]["spoofed"]),
    "DNS tunnel: unique names": Sweep(
        "dns", {"unique_subdomains": [5, 10, 15, 20, 25, 30, 40, 50, 60, 80, 100],
                "min_entropy_bits": [2.0, 2.5, 3.0, 3.25, 3.5, 3.75]}, DnsDetector, ("tunnel",),
        lambda t: t["scenario"] == "dns_tunnel"),
}


def table_check(title):
    """For each point: does every row of the PLAN.md table still get the right answer?"""
    from tests.scenarios import ROWS

    sweep, base = SWEEPS[title], config.load()
    rows = [(build(), [expected] if expected == sweep.section else []) for build, expected, _ in ROWS.values()]
    return title, [all([a.detector for a in analyse(pkts, sweep.config(base, point), (sweep.detector,))] == want
                       for pkts, want in rows) for point in sweep.points]


def choose(results):
    """`results` is a list of (point, recall, false alerts per hour, passes the table). Returns the chosen point."""
    results = [r for r in results if r[3]]
    allowed = [r for r in results if r[2] <= MAX_FALSE_ALERTS_PER_HOUR]
    if not allowed:
        fewest = min(r[2] for r in results)
        allowed = [r for r in results if r[2] == fewest]
    best = max(r[1] for r in allowed)
    left = [r[0] for r in allowed if r[1] == best]
    chosen = {}
    for setting in left[0]:  # settle one setting at a time, taking the middle value
        values = sorted({point[setting] for point in left})
        chosen[setting] = values[(len(values) - 1) // 2]
        left = [point for point in left if point[setting] == chosen[setting]]
    return chosen
