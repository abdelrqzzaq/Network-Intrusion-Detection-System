"""Matches alerts to attacks. The rules are in eval/README.md."""
from dataclasses import dataclass, field
from statistics import median

GRACE_SECONDS = 5


@dataclass(frozen=True)
class Attack:
    detector: str
    start: float
    end: float
    names: frozenset
    label: str = ""


@dataclass(frozen=True)
class Seen:
    """One alert, from either detector, in the form the scorer needs."""
    detector: str
    start: float
    end: float
    names: frozenset
    kind: str = ""


@dataclass
class Run:
    name: str
    hours: float
    attacks: list
    alerts: list


@dataclass
class Score:
    attacks: int = 0
    caught: int = 0
    true_alerts: int = 0
    false_alerts: int = 0
    normal_hours: float = 0.0
    normal_false_alerts: int = 0
    delays: list = field(default_factory=list)
    missed: list = field(default_factory=list)

    def summary(self):
        alerts = self.true_alerts + self.false_alerts
        return {
            "attacks": self.attacks, "caught": self.caught,
            "recall": self.caught / self.attacks if self.attacks else None,
            "alerts": alerts, "true_alerts": self.true_alerts, "false_alerts": self.false_alerts,
            "precision": self.true_alerts / alerts if alerts else None,
            "alerts_per_caught_attack": self.true_alerts / self.caught if self.caught else None,
            "normal_hours": self.normal_hours, "normal_false_alerts": self.normal_false_alerts,
            "false_alerts_per_hour": self.normal_false_alerts / self.normal_hours if self.normal_hours else None,
            "median_seconds_to_detect": median(self.delays) if self.delays else None,
            "missed": self.missed,
        }


def matches(alert, attack):
    return (alert.detector == attack.detector and bool(alert.names & attack.names)
            and alert.start <= attack.end + GRACE_SECONDS and alert.end >= attack.start)


def score(runs, detector=None):
    """Score some runs, for one detector or for all of them together."""
    total = Score()
    for run in runs:
        attacks = [a for a in run.attacks if detector in (None, a.detector)]
        alerts = [a for a in run.alerts if detector in (None, a.detector)]
        for attack in attacks:
            total.attacks += 1
            hits = [a for a in alerts if matches(a, attack)]
            if hits:
                total.caught += 1
                total.delays.append(max(0.0, min(a.start for a in hits) - attack.start))
            else:
                total.missed.append(f"{run.name}: {attack.label}" if attack.label else run.name)
        true = sum(any(matches(alert, attack) for attack in attacks) for alert in alerts)
        total.true_alerts += true
        total.false_alerts += len(alerts) - true
        if not run.attacks:
            total.normal_hours += run.hours
            total.normal_false_alerts += len(alerts)
    return total
