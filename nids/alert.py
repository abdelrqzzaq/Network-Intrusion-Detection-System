"""Alert format. One incident is one id, however many packets it takes."""
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Finding:
    """What a detector reports each time a packet is over a threshold."""
    detector: str
    kind: str
    subject: tuple    # findings with the same detector, kind and subject are one incident
    severity: str     # medium or high
    source: str
    target: str
    attack_id: str    # MITRE ATT&CK technique
    observed: int     # how much was already seen when the threshold was crossed
    evidence: dict
    threshold: dict


@dataclass
class Alert:
    id: str
    status: str       # open, escalated or closed
    time: float       # when the alert was raised, in packet time
    last_seen: float
    detector: str
    kind: str
    severity: str
    source: str
    target: str
    count: int
    attack_id: str
    evidence: dict
    threshold: dict

    @classmethod
    def from_finding(cls, f, now):
        raw = repr((f.detector, f.kind, f.subject, now)).encode()
        return cls(hashlib.sha256(raw).hexdigest()[:12], "open", now, now, f.detector, f.kind,
                   f.severity, f.source, f.target, f.observed, f.attack_id, f.evidence, f.threshold)

    def to_json(self):
        # json.dumps escapes control characters, so a hostile DNS name can't forge a line.
        data = asdict(self)
        for name in ("time", "last_seen"):
            data[name] = datetime.fromtimestamp(data[name], timezone.utc).isoformat(timespec="microseconds")
        return json.dumps(data)
