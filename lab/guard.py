"""Keeps attack traffic inside the lab. Every scenario passes through here first.

Two independent checks, both fixed in code so no setting can switch them off:
  1. the target must be an address inside the lab subnet
  2. this machine must have no route out, which is only true in the lab network
"""
import ipaddress
from pathlib import Path

LAB_SUBNET = ipaddress.ip_network("172.30.0.0/16")
MAX_PACKETS_PER_SECOND = 200


class OutsideLab(Exception):
    pass


def check_target(target):
    """Return the target if it is a lab address. Names are refused, because they could resolve anywhere."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        raise OutsideLab(f"{target!r} is not an IP address") from None
    if address not in LAB_SUBNET:
        raise OutsideLab(f"{target} is outside the lab subnet {LAB_SUBNET}")
    return str(address)


def check_isolated(route_table="/proc/net/route", ipv6_table="/proc/net/ipv6_route"):
    """Refuse to run on any machine that has a default route."""
    routes = Path(route_table)
    if not routes.exists():
        raise OutsideLab("this is not a lab container")
    for line in routes.read_text().splitlines()[1:]:
        if line.split()[1] == "00000000":
            raise OutsideLab("this machine has a default route, so it is not an isolated lab container")
    ipv6 = Path(ipv6_table)
    for line in ipv6.read_text().splitlines() if ipv6.exists() else []:
        fields = line.split()
        if fields[0] == "0" * 32 and fields[1] == "00" and fields[-1] != "lo":
            raise OutsideLab("this machine has an IPv6 default route, so it is not an isolated lab container")


def check_rate(packets_per_second):
    if not 0 < packets_per_second <= MAX_PACKETS_PER_SECOND:
        raise OutsideLab(f"rate must be between 0 and {MAX_PACKETS_PER_SECOND} packets a second")
    return packets_per_second
