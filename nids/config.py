"""Loads thresholds. The values live only in config.toml, never in code."""
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

DEFAULTS = Path(__file__).with_name("config.toml")


@dataclass(frozen=True)
class EngineConfig:
    incident_quiet_seconds: float
    clock_reset_seconds: float
    max_open_incidents: int
    max_keys: int
    max_items_per_key: int


@dataclass(frozen=True)
class ScanConfig:
    window_seconds: float
    vertical_ports: int
    horizontal_hosts: int
    stealth_ports: int
    answer_timeout_seconds: float
    connection_ttl_seconds: float
    max_connections: int


@dataclass(frozen=True)
class ArpConfig:
    flip_window_seconds: float
    flips_for_high: int
    table_ttl_seconds: float
    pinned: dict


@dataclass(frozen=True)
class IcmpConfig:
    window_seconds: float
    per_source: int
    per_target: int


@dataclass(frozen=True)
class DnsConfig:
    window_seconds: float
    unique_subdomains: int
    min_entropy_bits: float


@dataclass(frozen=True)
class Config:
    engine: EngineConfig
    scan: ScanConfig
    arp: ArpConfig
    icmp: IcmpConfig
    dns: DnsConfig


def load(override=None):
    """Read the defaults, then apply an optional TOML file on top of them."""
    data = tomllib.loads(DEFAULTS.read_text(encoding="utf-8"))
    if override:
        for section, values in tomllib.loads(Path(override).read_text(encoding="utf-8")).items():
            if section not in data or not isinstance(values, dict):
                raise ValueError(f"unknown config section: {section}")
            unknown = values.keys() - data[section].keys()
            if unknown:
                raise ValueError(f"unknown setting in [{section}]: {', '.join(sorted(unknown))}")
            data[section].update(values)
    for section, values in data.items():
        for name, value in values.items():
            if name == "pinned":
                if not isinstance(value, dict) or not all(isinstance(m, str) for m in value.values()):
                    raise ValueError("[arp.pinned] must map IP addresses to MAC addresses")
            elif isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"[{section}] {name} must be a number above zero")
    return Config(**{f.name: f.type(**data[f.name]) for f in fields(Config)})
