# Network Intrusion Detection System

Detects port scans, ARP spoofing, ICMP floods and DNS tunnelling, from a live interface or a saved capture.

## Use it

Needs Python 3.11 or newer.

```
pip install -e ".[dev]"
nids pcap capture.pcap          # no root needed
sudo nids live --iface eth0     # needs tcpdump; sudo needs the full path if you use a virtual environment
python -m pytest
```

Alerts are JSON Lines on standard output. Each incident has one `id`, with a line when it opens, a line if its severity rises, and a line with the final count when it closes.

Thresholds and the reason for each are in [`nids/config.toml`](nids/config.toml). Override them with `nids --config my.toml ...`. The main ones were tuned on lab captures.

## Attack lab

`make lab-up`, then `make attack SCENARIO=syn_scan`. It runs in an isolated Docker network. See [`lab/README.md`](lab/README.md).

## Dashboard

```
pip install -e ".[dashboard]"
python -m dashboard
```

Shows lab alerts within seconds at <http://127.0.0.1:8000>, with the evidence for each and an optional explanation from Claude. It works without an API key. See [`dashboard/README.md`](dashboard/README.md).

## Results

<!-- results -->
| Attack | Runs | Caught, before | Caught, after | False alerts per hour, before | After |
|---|---:|---:|---:|---:|---:|
| Port scan | 50 | 28% | 80% | 3,393.1 | 1.5 |
| ARP spoofing | 10 | 100% | 100% | 0.0 | 0.0 |
| Ping flood | 10 | 20% | 100% | 6.0 | 0.0 |
| DNS tunnel | 10 | 20% | 80% | 743.1 | 1.0 |
| **All** | 80 | 35% | 85% | 4,142.2 | 2.5 |
<!-- end results -->

"Before" is the original `nids.py`. Every number comes from `make eval`, on lab captures that were not used for tuning. More detail is in [`eval/results/results.md`](eval/results/results.md), and the scoring rules are in [`eval/README.md`](eval/README.md).

## What it misses

- **Slow scans:** all ten in the final captures. They try 8 to 12 ports a minute, and the limit is 25. A lower limit would raise false alarms on clients that make many small transfers.
- **Slow DNS tunnels:** under 60 new names a minute, or names made of real words. DNS over HTTPS is invisible.
- **Distributed scans:** each source is counted on its own.
- **Other scan types:** ACK and UDP scans.
- **ARP poisoning that began before the sensor started**, unless the address is pinned in the config.
- **IPv6 neighbour spoofing**, the IPv6 version of ARP spoofing.
- **Floods other than ping**, such as SYN or UDP floods.
- **Split traffic:** IP fragments and TCP segments are not reassembled.
- **Memory limits:** a flood of spoofed sources can push another attacker's history out of the tables.

It can also raise false alarms on a client making many passive FTP transfers, on a content network that names every object, or if the sensor sees only one direction of the traffic. A flood from one source sometimes raises a second alert for "many sources".
