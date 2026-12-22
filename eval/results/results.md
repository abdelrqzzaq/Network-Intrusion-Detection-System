# Results

Made by `make eval`. Do not edit. The rules are in [`eval/README.md`](../README.md).

80 attacks and 2.0 hours of normal-only traffic, from captures that were not used for tuning.

| Detector | Attacks | Recall, before | Recall, after | Precision, before | Precision, after | False alerts per hour, before | False alerts per hour, after | Time to detect, after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Port scan | 50 | 28% | 80% | 31% | 93% | 3,393.1 | 1.5 | 0.2 s |
| ARP spoofing | 10 | 100% | 100% | 100% | 100% | 0.0 | 0.0 | 0.6 s |
| Ping flood | 10 | 20% | 100% | 12% | 91% | 6.0 | 0.0 | 1.4 s |
| DNS tunnel | 10 | 20% | 80% | 17% | 80% | 743.1 | 1.0 | 9.2 s |
| **All** | 80 | 35% | 85% | 29% | 92% | 4,142.2 | 2.5 | 0.6 s |

Alerts per caught attack: 178.8 before, 1.0 after.

False alerts per hour by kind of normal traffic:

| Traffic | Before | After |
|---|---:|---:|
| Everyday | 3,548.0 | 0.0 |
| Awkward | 4,732.7 | 5.0 |

![Recall and false alerts, before and after](before-after.svg)

## Attacks still missed

- `dns_tunnel-106: dns_tunnel {"encoding": "hex", "bytes_per_query": 30, "queries_per_second": 0.5, "tcp": false}`
- `dns_tunnel-107: dns_tunnel {"encoding": "base32", "bytes_per_query": 10, "queries_per_second": 0.5, "tcp": false}`
- `slow_scan-101: slow_scan {"ports": 26, "delay_seconds": 6}`
- `slow_scan-102: slow_scan {"ports": 20, "delay_seconds": 8}`
- `slow_scan-103: slow_scan {"ports": 26, "delay_seconds": 6}`
- `slow_scan-104: slow_scan {"ports": 32, "delay_seconds": 5}`
- `slow_scan-105: slow_scan {"ports": 32, "delay_seconds": 5}`
- `slow_scan-106: slow_scan {"ports": 26, "delay_seconds": 6}`
- `slow_scan-107: slow_scan {"ports": 32, "delay_seconds": 5}`
- `slow_scan-108: slow_scan {"ports": 32, "delay_seconds": 5}`
- `slow_scan-109: slow_scan {"ports": 20, "delay_seconds": 8}`
- `slow_scan-110: slow_scan {"ports": 26, "delay_seconds": 6}`

## Thresholds

![What each threshold trades off](thresholds.svg)

| Threshold | Chosen by the rule | In config.toml |
|---|---|---|
| SYN scan: ports | `vertical_ports` 25 | `vertical_ports` 25 |
| FIN, NULL, Xmas scan: ports | `stealth_ports` 8 | `stealth_ports` 8 |
| Ping flood: pings per source | `per_source` 80 | `per_source` 80 |
| Spoofed flood: pings per target | `per_target` 80 | `per_target` 80 |
| DNS tunnel: unique names | `unique_subdomains` 60, `min_entropy_bits` 3.0 | `unique_subdomains` 60, `min_entropy_bits` 3.0 |
