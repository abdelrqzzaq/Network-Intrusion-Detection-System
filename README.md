# Network Intrusion Detection System

A network intrusion detector in Python, with a sandboxed lab that attacks it and a scoreboard that shows what it catches and what it misses.

![Three attacks recorded in the lab, replayed on the dashboard: a port scan, ARP spoofing and a DNS tunnel](docs/demo.gif)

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

"Before" is my original [98-line script](legacy/nids_original.py). Both versions were scored on the same lab captures, none of which were used for tuning. False alerts are measured over two hours of normal traffic, half of it chosen to look suspicious.

![Attacks caught and false alerts per hour, before and after](eval/results/before-after.svg)

## Quick start

You need Linux or WSL, with Git, Docker with Compose, `make`, and Python 3.11 or newer.

```
git clone https://github.com/abdelrqzzaq/Network-Intrusion-Detection-System.git
cd Network-Intrusion-Detection-System
make lab-up
make attack SCENARIO=syn_scan
cat runs/*/alerts.jsonl
make lab-down
```

The attack takes under a minute. It runs in a Docker network with no route out, and the attack scripts refuse any target outside it. See [`lab/README.md`](lab/README.md) for the other scenarios.

To watch alerts arrive on a page, run this in a second terminal and open <http://127.0.0.1:8000>:

```
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,eval,dashboard]"
python -m dashboard
```

It works without an API key. With one, its Explain button asks Claude what an alert probably means. See [`dashboard/README.md`](dashboard/README.md).

With the same environment active, you can also use the detector on its own:

```
nids pcap capture.pcap                      # no root needed
sudo .venv/bin/nids live --iface eth0       # needs tcpdump
python -m pytest
```

## How each detector works

| Detector | What it looks for | ATT&CK |
|---|---|---|
| Port scan | One source trying 25 different ports on one target in a minute | [T1046](https://attack.mitre.org/techniques/T1046) |
| Stealth scan | FIN, NULL or Xmas packets, which normal connections don't send, to 8 ports in a minute | [T1046](https://attack.mitre.org/techniques/T1046) |
| Sweep | One source failing to connect to the same port on 15 hosts in a minute | [T1046](https://attack.mitre.org/techniques/T1046) |
| ARP spoofing | An IP address claimed by a new MAC address. High severity if it flips back and forth, or if the address is pinned | [T1557.002](https://attack.mitre.org/techniques/T1557/002) |
| Ping flood | 80 pings in 10 seconds from one source, or to one target from many | [T1498.001](https://attack.mitre.org/techniques/T1498/001) |
| DNS tunnel | 60 different, random-looking names under one domain in a minute | [T1071.004](https://attack.mitre.org/techniques/T1071/004) |

Time comes only from the packets, so the same capture always gives the same alerts. Each attack raises one alert that is updated, not one per packet. Every limit is in [`nids/config.toml`](nids/config.toml) with the reason for it. Scans, floods and DNS work over IPv6 too.

The hardest limit to set was the port-scan one. [Here is how I chose it.](docs/design.md)

## What it misses, and how to get past it

- **Go slowly.** All ten slow scans in the final captures got through. They tried 8 to 12 ports a minute, and the limit is 25.
- **Trickle data out over DNS.** Two of ten DNS tunnels got through at one name every two seconds. Names made of real words would also help, and DNS over HTTPS is invisible to it.
- **Use several machines.** Each source is counted on its own.
- **Use an ACK or UDP scan.** Neither is detected.
- **Start before the sensor does.** ARP poisoning that is already under way looks normal, unless the address is pinned.
- **Use the IPv6 version of ARP spoofing**, or flood with SYN or UDP packets instead of pings.
- **Split packets up.** IP fragments and TCP segments are not put back together.
- **Overflow its memory.** Enough fake sources push a real attacker's history out.

It also raises false alarms on clients that make many small FTP-style transfers, and on content networks that give every object its own name. A flood from one source sometimes raises a second alert for "many sources".

## How it was measured

`make eval` rebuilds every number and chart from the captures in [`eval/captures`](eval/captures), and CI fails if they differ from the committed ones. The [scoring rules](eval/README.md) were written before the final scoring. Thresholds were tuned on one set of captures and scored on another. The [full results](eval/results/results.md) list every missed attack.

The lab's normal traffic comes from a script in this repo. Real networks are messier, so expect more false alarms than the lab shows. That is why the detector was also run on public data.

### On CIC-IDS2017

<!-- cic -->
| Measure | Before | After |
|---|---:|---:|
| Friday: scans caught, of the 5 visible in the capture | 4 (80%) | 4 (80%) |
| Friday: windows caught, of the 27 published | 8 (30%) | 4 (15%) |
| Friday afternoon: scan alerts raised | 182,940 | 4 |
| Friday afternoon: share of those that were real | 88% | 100% |
| Monday: false alerts in 8.1 hours of normal traffic | 145,497 | 0 |
<!-- end cic -->

Both versions caught the same four TCP scans and missed the UDP one. The difference is the noise: the original raised 182,940 scan alerts that afternoon, and this version raised four.

Only 5 of the 27 published scans are visible in the capture. The dataset's firewall most likely blocked the rest before the traffic was recorded. The original "catches" more of the published windows only because it alerts on every new connection from an address once it has seen 30. The [window-by-window table](eval/results/cic.md) shows what the capture contains. No false alerts on one normal day in 2017 is a good sign, not a promise.

The dataset has known problems. Published studies found errors in its labels and flow features, so this project uses only the raw packets and the published attack schedule. It has no ARP spoofing, ping flood or DNS tunnelling, so those are scored only in the lab. Sources, citations and how to get it: [`eval/CIC-IDS2017.md`](eval/CIC-IDS2017.md).

## How I used Claude Code

I wrote the original detector and the [plan](PLAN.md). Claude Code wrote most of the code in this version, working through that plan stage by stage. Tests, the isolation checks and the scoring rules are there so the result can be checked without trusting either of us.
