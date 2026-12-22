"""Detector behaviour beyond the PLAN.md table, including known blind spots."""
from dataclasses import replace

import pytest
from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, ICMPv6EchoRequest, IPv6

from nids import config
from nids.engine import analyse
from scenarios import (
    ATTACKER, ATTACKER6, CLIENT, MAC_A, MAC_B, TARGET, TARGET6,
    https_connections, port_scan, wire,
)

CFG = config.load()


def kinds(packets, cfg=CFG):
    return [(a.detector, a.kind) for a in analyse(packets, cfg)]


def syn(src, dst, port, t, sport=50000):
    return wire(IP(src=src, dst=dst) / TCP(sport=sport, dport=port, flags="S"), t)


# --- scans ---

def test_vertical_threshold_is_exact():
    assert kinds(port_scan("S", CFG.scan.vertical_ports - 1)) == []
    assert kinds(port_scan("S", CFG.scan.vertical_ports)) == [("scan", "vertical_syn")]


@pytest.mark.parametrize("refused", [True, False], ids=["refused", "no_answer"])
def test_horizontal_scan(refused):
    pkts = []
    for i in range(30):
        host = f"10.10.1.{i + 1}"
        pkts.append(syn(ATTACKER, host, 22, i * 0.2))
        if refused:
            pkts.append(wire(IP(src=host, dst=ATTACKER) / TCP(sport=22, dport=50000, flags="RA"), i * 0.2 + 0.01))
    pkts.append(syn(CLIENT, TARGET, 80, 12))  # moves the clock past the answer timeout
    alerts = analyse(pkts, CFG)
    assert [(a.kind, a.source, a.target, a.count) for a in alerts] == [("horizontal", ATTACKER, "*:22", 30)]


def test_reaching_many_hosts_that_answer_is_normal():
    assert kinds(https_connections(n=200, servers=200)) == []


def test_bare_fins_on_known_connections_are_ignored():
    pkts = []
    for i in range(20):
        port = 8000 + i
        there = dict(sport=41000, dport=port)
        # Spread out so opening the connections is not itself a vertical scan.
        t = i * 10.0
        pkts += [
            wire(IP(src=CLIENT, dst=TARGET) / TCP(flags="S", **there), t),
            wire(IP(src=TARGET, dst=CLIENT) / TCP(flags="SA", sport=port, dport=41000), t + 0.01),
        ]
    pkts += [wire(IP(src=CLIENT, dst=TARGET) / TCP(flags="F", sport=41000, dport=8000 + i), 200 + i * 0.01)
             for i in range(20)]
    assert kinds(pkts) == []


def test_blind_spot_slow_scan_is_missed():
    """One port a minute under the limit is never caught. Listed in the README."""
    assert kinds(port_scan("S", 200, gap=60 / (CFG.scan.vertical_ports - 1))) == []


# --- ARP ---

def arp(mac, t, op=2, ip="10.10.0.1"):
    return wire(ARP(op=op, psrc=ip, hwsrc=mac, pdst=CLIENT), t)


def test_arp_flapping_is_one_high_alert():
    pkts = [arp(MAC_B if i % 2 else MAC_A, i) for i in range(20)]
    alerts = analyse(pkts, CFG)
    assert [(a.kind, a.severity, a.count) for a in alerts] == [("mac_change", "high", 19)]


def test_arp_single_change_is_medium():
    assert [a.severity for a in analyse([arp(MAC_A, 0), arp(MAC_B, 1)], CFG)] == ["medium"]


def test_arp_poisoning_by_request_is_caught():
    assert kinds([arp(MAC_A, 0), arp(MAC_B, 1, op=1)]) == [("arp", "mac_change")]


def test_pinned_gateway_alerts_on_first_wrong_mac():
    cfg = replace(CFG, arp=replace(CFG.arp, pinned={"10.10.0.1": MAC_A.upper()}))
    assert kinds([arp(MAC_A, 0)], cfg) == []
    alerts = analyse([arp(MAC_B, 0), arp(MAC_B, 1)], cfg)
    assert [(a.kind, a.severity, a.count) for a in alerts] == [("pinned_mismatch", "high", 2)]


# --- ICMP and DNS ---

def test_ipv6_ping_flood():
    pkts = [wire(IPv6(src=ATTACKER6, dst=TARGET6) / ICMPv6EchoRequest(seq=i), i * 0.01) for i in range(200)]
    assert kinds(pkts) == [("icmp", "source_flood")]


def dns_queries(names, ip=None, gap=0.1):
    ip = ip or IP(src=CLIENT, dst="10.10.0.53")
    return [wire(ip / UDP(sport=5353, dport=53) / DNS(rd=1, qd=DNSQR(qname=n)), i * gap) for i, n in enumerate(names)]


def hex_names(n, parent="example.com"):
    return [f"{i * 0x9E3779B97F4A7C15F39CC0605CEDC835 % 2**128:032x}.{parent}" for i in range(1, n + 1)]


def test_ipv6_dns_tunnel():
    assert kinds(dns_queries(hex_names(100), IPv6(src=ATTACKER6, dst=TARGET6))) == [("dns", "tunnel")]


def test_many_readable_subdomains_are_normal():
    assert kinds(dns_queries([f"shop-{i}.example.com" for i in range(200)])) == []


def test_repeating_one_random_name_is_normal():
    assert kinds(dns_queries(hex_names(1) * 200)) == []


def test_random_names_under_different_parents_are_not_grouped():
    names = [n for i in range(60) for n in hex_names(1, f"site{i}.co.uk")]
    assert kinds(dns_queries(names)) == []
