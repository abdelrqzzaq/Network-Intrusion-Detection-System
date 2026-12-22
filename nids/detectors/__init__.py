from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6


def endpoints(pkt):
    """(source, destination) for IPv4 or IPv6, or None."""
    for layer in (IP, IPv6):
        if layer in pkt:
            return pkt[layer].src, pkt[layer].dst
    return None
