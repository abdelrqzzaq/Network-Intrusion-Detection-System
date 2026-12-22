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

Thresholds and the reason for each are in [`nids/config.toml`](nids/config.toml). Override them with `nids --config my.toml ...`. They are starting values and have not been tuned on measured data yet.

## Attack lab

`make lab-up`, then `make attack SCENARIO=syn_scan`. It runs in an isolated Docker network. See [`lab/README.md`](lab/README.md).

## What it misses

- **Slow scans:** 14 ports a minute from one source stays under the limit.
- **Distributed scans:** each source is counted on its own.
- **Other scan types:** ACK and UDP scans are not detected.
- **ARP poisoning that began before the sensor started**, unless the address is pinned in the config.
- **IPv6 neighbour spoofing**, the IPv6 version of ARP spoofing.
- **Floods other than ping**, such as SYN or UDP floods.
- **Quiet DNS tunnels:** fewer than 50 new names a minute, short names, names made of real words, or DNS over HTTPS.
- **Split traffic:** IP fragments and TCP segments are not reassembled.
- **Memory limits:** a flood of spoofed sources can push another attacker's history out of the tables.

It can also raise false alarms, for example on a client making many passive FTP transfers, or if the sensor sees only one direction of the traffic.
