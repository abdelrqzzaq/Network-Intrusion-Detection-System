"""DNS tunnelling (T1071.004).

Signal: one source asks for many different names under one parent domain, and
those names look like encoded data. Both must be true. Length alone never alerts.

Randomness is the Shannon entropy of each name's characters, averaged over the
window. It rises with length too: random hex only passes 3.5 bits at about 26
characters and base32 at about 16, while a long readable name can also pass.
That is why the number of unique names has to agree.

Evasion: query slowly, rotate parent domains, encode data as real words, use
shorter names, split a TCP query across segments, or use DNS over HTTPS.
"""
from collections import Counter
from itertools import islice
from math import log2

from scapy.layers.dns import DNS
from scapy.layers.inet import TCP, UDP

from nids.alert import Finding
from nids.detectors import endpoints
from nids.state import Windows

SHARED_SUFFIXES = {"ac", "co", "com", "edu", "gov", "net", "org"}


def split_name(name):
    """('a.b', 'example.com') for a.b.example.com. Handles names like example.co.uk."""
    labels = name.rstrip(".").split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SHARED_SUFFIXES else 2
    return ".".join(labels[:-keep]), ".".join(labels[-keep:])


def entropy(text):
    return -sum(n / len(text) * log2(n / len(text)) for n in Counter(text).values())


class DnsDetector:
    def __init__(self, config):
        self.cfg = config.dns
        self.names = Windows(self.cfg.window_seconds, config.engine.max_keys, config.engine.max_items_per_key)

    def inspect(self, pkt, now):
        ends = endpoints(pkt)
        if ends is None or DNS not in pkt or pkt[DNS].qr != 0:
            return
        l4 = next((pkt[layer] for layer in (UDP, TCP) if layer in pkt), None)
        if l4 is None or l4.dport != 53:
            return
        for question in pkt[DNS].qd or []:
            # Lower case, because some resolvers randomise case and would look like new names.
            name = question.qname.decode("ascii", errors="backslashreplace").lower()
            subdomain, parent = split_name(name)
            if subdomain:
                yield from self._query(ends[0], parent, subdomain, now)

    def _query(self, src, parent, subdomain, now):
        window = self.names.add((src, parent), subdomain, now, entropy(subdomain.replace(".", "") or "."))
        mean = window.total / len(window)
        if len(window) >= self.cfg.unique_subdomains and mean >= self.cfg.min_entropy_bits:
            yield Finding(
                "dns", "tunnel", (src, parent), "high", src, parent, "T1071.004", len(window),
                {"unique_subdomains_in_window": len(window), "mean_entropy_bits": round(mean, 2),
                 "sample_subdomains": list(islice(window.items, 3))},
                {"name": "dns.unique_subdomains", "value": self.cfg.unique_subdomains,
                 "window_seconds": self.cfg.window_seconds, "min_entropy_bits": self.cfg.min_entropy_bits})
