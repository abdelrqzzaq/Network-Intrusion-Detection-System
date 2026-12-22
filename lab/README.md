# Attack lab

An isolated Docker network where attacks run against a target and the sensor records what happens.

```
make lab-up
make attack SCENARIO=syn_scan      # SEED=2 varies speed and size, PROFILE=awkward adds trickier normal traffic
make normal SECONDS=120            # ordinary traffic only
make lab-test                      # proves the network is isolated
make lab-down
```

Needs Linux (or WSL) with Docker, Compose and `make`.

Each run saves a folder in `runs/` with:

| File | Contents |
|---|---|
| `capture.pcap` | every packet the sensor saw |
| `truth.jsonl` | what was attacked, when, from where, and with which technique |
| `alerts.jsonl` | what the live detector reported |

## Scenarios

| Name | Tool | ATT&CK |
|---|---|---|
| `syn_scan`, `fin_scan`, `null_scan`, `xmas_scan` | nmap | T1046 |
| `slow_scan` | nmap, one probe every 5 to 8 seconds | T1046 |
| `arp_spoof` | Scapy | T1557.002 |
| `icmp_flood`, capped at 200 packets a second | Scapy | T1498.001 |
| `dns_tunnel`, over UDP or TCP | Python sockets | T1071.004 |

## Layout

| Container | Address | Job |
|---|---|---|
| `target` | 172.30.0.20 | web server, DNS server, spare open ports |
| `sensor` | shares the target's | runs `nids live` and `tcpdump` |
| `client` | 172.30.0.10 | makes ordinary traffic, so false alarms can be measured |
| `attacker` | 172.30.0.66 | runs one scenario at a time |

**What the sensor can't see.** It shares the target's network connection, so it sees only the target's own traffic and broadcasts. An attack between two other machines is invisible to it, and so is a sweep across many hosts: it would see only the one probe that reaches the target. A mirror port on the switch would fix that.

## Keeping attacks inside

- The network is marked `internal`, so it has no route out.
- Attack scripts refuse any target outside `172.30.0.0/16`, and any name instead of an address.
- They also refuse to run on a machine that has a default route, which every normal computer does.
