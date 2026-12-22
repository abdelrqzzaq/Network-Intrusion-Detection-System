"""Packets for every row of the "Where it stands today" table in PLAN.md.

Nothing here touches a network. Packets are built, serialised and parsed again,
so detectors see what they would see on the wire. All randomness is seeded.
"""
import random

from scapy.all import (
    ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, IPv6,
)

T0 = 1_700_000_000.0
CLIENT, ATTACKER, TARGET = "10.10.0.5", "10.10.0.66", "10.10.0.20"
ATTACKER6, TARGET6 = "fd00::66", "fd00::20"
RESOLVER = "10.10.0.53"
MAC_A, MAC_B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"


def wire(pkt, t):
    """Round-trip through bytes and stamp with the packet's own time."""
    out = Ether(bytes(Ether(src=MAC_A, dst=MAC_B) / pkt))
    out.time = T0 + t
    return out


def https_connections(n=200, servers=40):
    """One client completing and cleanly closing n connections over 100 s."""
    pkts = []
    for i in range(n):
        t, sport = i * 0.5, 40000 + i
        server = f"203.0.113.{i % servers + 1}"
        out = lambda flags: IP(src=CLIENT, dst=server) / TCP(sport=sport, dport=443, flags=flags)
        back = lambda flags: IP(src=server, dst=CLIENT) / TCP(sport=443, dport=sport, flags=flags)
        steps = [out("S"), back("SA"), out("A"), out("PA"), back("PA"),
                 out("FA"), back("FA"), out("A")]
        pkts += [wire(p, t + k * 0.01) for k, p in enumerate(steps)]
    return pkts


def port_scan(flags, ports, gap=0.01, v6=False):
    """One source probing ports 1..n on one target; closed ports answer RST."""
    ip = (lambda s, d: IPv6(src=s, dst=d)) if v6 else (lambda s, d: IP(src=s, dst=d))
    a, b = (ATTACKER6, TARGET6) if v6 else (ATTACKER, TARGET)
    pkts = []
    for i in range(ports):
        pkts.append(wire(ip(a, b) / TCP(sport=54321, dport=i + 1, flags=flags), i * gap))
        pkts.append(wire(ip(b, a) / TCP(sport=i + 1, dport=54321, flags="RA"), i * gap + 0.001))
    return pkts


def ping_spoofed_flood(n=1000):
    """n sources, one ping each, one victim, 10 s."""
    return [wire(IP(src=f"198.18.{i // 250}.{i % 250 + 1}", dst=TARGET) / ICMP(), i * 0.01)
            for i in range(n)]


def ping_flood(n=1000):
    return [wire(IP(src=ATTACKER, dst=TARGET) / ICMP(), i * 0.01) for i in range(n)]


def ping_slow(n=60, gap=1.0):
    """What `ping` does by default: one a second."""
    return [wire(IP(src=CLIENT, dst=TARGET) / ICMP(seq=i), i * gap) for i in range(n)]


def arp_mac_change(later_replies=20):
    """MAC A, then one change to MAC B, then B keeps answering normally."""
    macs = [MAC_A] + [MAC_B] * (1 + later_replies)
    return [wire(ARP(op=2, psrc="10.10.0.1", hwsrc=m, pdst=CLIENT), i * 5.0)
            for i, m in enumerate(macs)]


def _dns(name, t, tcp=False, sport=5353):
    l4 = TCP(sport=sport, dport=53, flags="PA") if tcp else UDP(sport=sport, dport=53)
    return wire(IP(src=CLIENT, dst=RESOLVER) / l4 / DNS(rd=1, qd=DNSQR(qname=name)), t)


def dns_long_cdn_name():
    return [_dns("media-prod-eu-west-1-static-assets.cdn.images.example.net", 0)]


def _tunnel_names(n, label_len, parent):
    rng = random.Random(1)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"  # base32, as real tunnels use
    return ["".join(rng.choices(alphabet, k=label_len)) + "." + parent for _ in range(n)]


def dns_tunnel_short(n=500):
    """500 unique 40-character names in 50 s."""
    return [_dns(q, i * 0.1) for i, q in enumerate(_tunnel_names(n, 26, "t.example.com"))]


def dns_tunnel_tcp(n=500):
    """The same tunnel with long names, over TCP."""
    return [_dns(q, i * 0.1, tcp=True, sport=30000 + i)
            for i, q in enumerate(_tunnel_names(n, 60, "t.example.com"))]


# id: (packets, detector that should raise exactly one alert or None, alerts by the original nids.py)
ROWS = {
    "https_200_normal": (https_connections, None, 171),
    "syn_scan_29_ports": (lambda: port_scan("S", 29), "scan", 0),
    "syn_scan_1000_ports": (lambda: port_scan("S", 1000), "scan", 971),
    "syn_ecn_scan_1000_ports": (lambda: port_scan("SEC", 1000), "scan", 0),
    "fin_scan_1000_ports": (lambda: port_scan("F", 1000), "scan", 0),
    "null_scan_1000_ports": (lambda: port_scan("", 1000), "scan", 0),
    "xmas_scan_1000_ports": (lambda: port_scan("FPU", 1000), "scan", 0),
    "ipv6_syn_scan_1000_ports": (lambda: port_scan("S", 1000, v6=True), "scan", 0),
    "icmp_1000_spoofed_sources": (ping_spoofed_flood, "icmp", 0),
    "icmp_60_slow_pings": (ping_slow, None, 1),
    # PLAN.md says 20. Measured: 21, the change itself plus each of the 20 later replies.
    "arp_one_change_then_20": (arp_mac_change, "arp", 21),
    "dns_one_long_cdn_name": (dns_long_cdn_name, None, 1),
    "dns_tunnel_500_short": (dns_tunnel_short, "dns", 0),
    "dns_tunnel_over_tcp": (dns_tunnel_tcp, "dns", 0),
}
