# NIDS Detection Lab: build plan

Turn `nids.py` into a small detection lab that attacks a sandboxed network, catches the attacks, and measures how well it did.

Written Dec 22, 2026 against the current repo (98 lines in `nids.py`, 26 in `test_all.py`).

## How to use this plan

1. Save this file as `PLAN.md` in the root of the repo.
2. Open Claude Code there and paste the prompt at the end of Stage 1.
3. Finish a stage, check its "Done when" list yourself, merge it and tag it. Then start the next stage in a fresh session.

Do all five stages in order. Each one builds on the last and leaves the repo working.

## Ground rules

Stage 1 copies these into `CLAUDE.md` so every session follows them.

- **Attack traffic stays in the lab.** Attacks run only on the isolated Docker network or as packets written to pcap files. Never against campus, home, work or public addresses.
- **One stage at a time.** Plan first, wait for approval, then build.
- **Failing test first.** Every bug gets a test that fails before the fix.
- **No invented numbers.** Every figure in the README comes from a command in the repo.
- **Abdel owns the detection logic.** For each detector, Claude explains the signal, the threshold and how an attacker would evade it. Abdel reviews it before merging.
- **Misses are reported.** A known blind spot goes in the README, not under the rug.

## Where it stands today

Measured by passing simulated packets straight to `packet_callback`, with state cleared before each test.

| Traffic | Should alert? | Alerts today | Cause |
|---|---|---:|---|
| 200 normal HTTPS connections | No | 171 | Counts SYNs, not ports; the count never resets |
| SYN scan, 29 ports | Yes | 0 | Under the fixed threshold of 30 |
| SYN scan, 1,000 ports | Once | 971 | No alert deduplication |
| SYN scan with ECN flags, 1,000 ports | Yes | 0 | `flags == "S"` needs an exact match |
| FIN scan, 1,000 ports | Yes | 0 | Not implemented |
| NULL scan, 1,000 ports | Yes | 0 | Not implemented |
| Xmas scan, 1,000 ports | Yes | 0 | Not implemented |
| IPv6 SYN scan, 1,000 ports | Yes | 0 | Only checks the IPv4 layer |
| 1,000 pings from 1,000 spoofed sources | Yes | 0 | Counts per source, never per target |
| 60 pings, however slowly they arrive | Not if slow | 1 | No time window |
| One MAC change, then 20 normal ARP replies | Once | 20 | The ARP table never updates |
| One long but ordinary CDN hostname | No | 1 | Length is the only DNS signal |
| DNS tunnel, 500 queries of about 40 characters | Yes | 0 | Length is the only DNS signal |
| Long DNS query over TCP | Yes | 0 | Only checks UDP |

Also: the interfaces are hardcoded (`lo`, `enp0s3`), it can't read saved captures, and `test_all.py` sends attacks without checking whether they were caught.

**Keep this table.** It is the "before" half of your before-and-after story.

## Target layout

```
nids/
  cli.py            nids live --iface ... | nids pcap file.pcap
  engine.py         feeds packets to detectors, deduplicates alerts
  alert.py          alert format, JSON Lines output
  config.py         thresholds, loaded from config.toml
  detectors/        scan.py  arp.py  icmp.py  dns.py
tests/              pytest, with packets built in code
lab/                docker-compose.yml, attack scenarios
eval/               scoring, threshold sweeps, results
dashboard/          Stage 4
```

---

## Stage 1: Fix detection

**Goal:** the detector is right on every row of the table above.

**Build**

- **Engine**
  - Use the packet's own timestamp, never the wall clock. The same pcap must always give the same alerts.
  - Expire old state and cap its size, so spoofed sources can't fill memory.
  - Raise one alert per incident, then update its count. Don't print a line per packet.
- **Alerts:** JSON Lines with time, detector, severity, source, target, evidence, ATT&CK ID and the threshold that fired.
- **Port scans**
  - Vertical: distinct ports per source and target pair, inside a time window.
  - Horizontal: one port across many hosts. Weigh this by failed connections, because normal browsing also reaches many hosts on port 443.
  - Test for SYN set and ACK clear, so extra flags don't hide a scan.
  - Add NULL, Xmas and FIN scans. FIN needs care: ignore FINs that belong to a connection already seen.
- **ARP:** alert once when a MAC changes, then update the table. Raise severity if the address flips back and forth. Allow a pinned gateway MAC in config.
- **ICMP:** rate per source and per target, inside a time window.
- **DNS:** group by source and parent domain. Combine unique subdomains, query volume and randomness. Length alone never alerts. Cover TCP.
- **IPv6** for scans, ICMP and DNS.
- **CLI:** pick the interface, or read a pcap with no root needed.

**Done when**

- [ ] Every row in the table is a pytest test, and all pass.
- [ ] Running the same pcap twice gives identical alerts.
- [ ] Tests run without root, on every push, in GitHub Actions.
- [ ] Every threshold is in `config.toml` with a one-line reason.

**Be ready to explain:** why count distinct ports instead of SYNs? How would you scan slowly enough to get past your own detector?

**Prompt**

```
Read PLAN.md, nids.py and test_all.py. Copy "Ground rules" into CLAUDE.md.

We are doing Stage 1 only. First, write pytest tests for every row of the
"Where it stands today" table, run them against the current code, and show me
which fail. Then propose a design for the engine and each detector, including
the signal, the starting threshold and how an attacker would evade it.
Stop there and wait for my approval before changing any detection code.
```

Tag it `v0.1`.

---

## Stage 2: Attack lab

**Goal:** one command starts an isolated network, runs an attack and records exactly what happened.

**Build**

- Three containers: **attacker**, **target** and **sensor** (your NIDS).
- A Docker network marked `internal: true`, so nothing can reach the internet.
- A script for each scenario. Each one writes a ground-truth line: scenario, start, end, source, target and technique.
- A **normal traffic** generator: web requests, DNS lookups and pings. Without it you can't measure false alarms.
- A pcap saved from every run, so Stage 3 can replay it.

| Scenario | Tool | ATT&CK |
|---|---|---|
| SYN, FIN, NULL and Xmas scans | nmap | T1046 Network Service Discovery |
| Slow scan (expect to miss this at first) | nmap with delays | T1046 Network Service Discovery |
| ARP spoofing | Scapy script | T1557.002 ARP Cache Poisoning |
| ICMP flood, rate-capped | Scapy or hping3 | T1498.001 Direct Network Flood |
| DNS tunnelling | Scapy script against a fake DNS server | T1071.004 Application Layer Protocol: DNS |

**Two traps**

- A container on a Docker network usually sees only its own traffic. Put the sensor in the target's network namespace (`network_mode: "service:target"`), or it will sit there seeing nothing.
- Attack scripts must refuse any target outside the lab subnet. Put that check in the code and test it.

**Done when**

- [ ] `make lab-up`, `make attack SCENARIO=syn_scan` and `make lab-down` work on a clean clone.
- [ ] A test proves the attacker container can't reach the internet.
- [ ] A test proves the scripts refuse an outside address.
- [ ] Every run saves a pcap and a matching ground-truth file.

**Be ready to explain:** where did you place the sensor, and what can it not see from there?

**Prompt**

```
Read CLAUDE.md and PLAN.md. We are doing Stage 2 only. Plan first and wait for
my approval.

Start with isolation: the internal network, the check that attack scripts refuse
targets outside the lab subnet, and tests for both. Only then add scenarios, one
at a time, each with a ground-truth record and a saved pcap. Confirm the sensor
really sees attacker-to-target traffic before adding the second scenario.
```

Tag it `v0.2`.

---

## Stage 3: Scoreboard

**Goal:** honest numbers for how well each detector works.

**Build**

- `make eval` replays saved captures, matches alerts to ground truth, and writes a results table and chart.
- For each detector, report:
  - **Recall:** share of attacks caught.
  - **Precision:** share of alerts that were real.
  - **False alerts per hour** of normal traffic.
  - **Time to detect** from the start of the attack.
- A threshold sweep showing the trade-off between missed attacks and false alarms. Use it to choose the final thresholds.
- Separate captures for tuning and for final scoring. Scoring on the data you tuned on inflates the result.
- The original `nids.py` scored on the same captures, for the before-and-after comparison.

**Outside data: CIC-IDS2017** (University of New Brunswick)

- **Friday, July 7** (8.3 GB) has port scans in the afternoon. Use it for recall.
- **Monday, July 3** (11 GB) is normal traffic only. Use it for false alerts.
- It has **no ARP spoofing, ICMP flood or DNS tunnelling** in its attack schedule, so those are scored only in your lab. Say so in the README.
- Published studies found errors in its labels and flow features. Use the **raw pcaps**, not the CSVs, and cite the known problems.
- Check timestamps before matching. The schedule is in local time and the pcap may not be.
- Scapy is slow on files this size. Cut a time slice with `editcap` first, or read with `dpkt`.
- Don't commit the dataset. Commit a download guide, and cite Sharafaldin, Lashkari and Ghorbani (ICISSP 2018).

**Done when**

- [ ] `make eval` rebuilds every number and chart from a clean clone, using the lab captures.
- [ ] The README table shows old and new detectors side by side.
- [ ] At least one attack you still miss is listed, with the reason.

**Be ready to explain:** which matters more to an analyst, fewer false alarms or fewer misses? Why did you pick this threshold?

**Prompt**

```
Read CLAUDE.md and PLAN.md. We are doing Stage 3 only. Plan first and wait for
my approval.

Before writing code, define exactly what counts as a true positive, a false
positive and a miss when one attack can raise several alerts. Build the scorer
with tests on small hand-made cases where I can check the answer myself. Then
score the original nids.py and the new version on the same captures. Use the lab
captures first; add CIC-IDS2017 only once those work. Do not tune thresholds on
the captures used for final scoring.
```

Tag it `v0.3`.

---

## Stage 4: Dashboard

**Goal:** a live screen that makes a good demo.

**Build**

- A small FastAPI app that reads the alert file and streams new alerts to one page.
- A timeline, a filterable alert list, and a detail panel with the evidence and ATT&CK technique.
- An **Explain** button. Claude returns what happened, how confident it is, the likely harmless explanations and what to check next.
- Use structured outputs (`output_config.format`) so the answer always fits your schema.
- Saved example explanations, so the demo works with no API key.

**Security details worth getting right**

- **Alert text is attacker-controlled.** Someone can put instructions to the model inside a DNS name. Send it as labelled data, limit its length, escape it on the page, and add a test with a hostile hostname.
- **Claude explains, it never acts.** It can't block hosts, change thresholds or close alerts.
- Send only the alert's fields, never raw packets. Lab data only.
- Keep the key in an environment variable. Bind the dashboard to `127.0.0.1`.
- Run the dashboard outside the isolated lab network and share the alert file through a volume. Otherwise your browser may not reach it.

**API key:** the Explain button uses the Claude API, which needs its own key and is billed separately from your Claude plan. Cache each explanation and set a spending limit.

**Done when**

- [ ] An attack started in the lab shows up on the page within a few seconds.
- [ ] It works with no API key, using the saved examples.
- [ ] The hostile hostname test passes.

**Be ready to explain:** what could go wrong if you let a model triage alerts by itself?

**Prompt**

```
Read CLAUDE.md and PLAN.md. We are doing Stage 4 only. Plan first and wait for
my approval.

Build the live dashboard first, with no AI in it. Then add Explain using the
Claude API with structured outputs; check the current Anthropic docs for the
request format instead of relying on memory. Treat every alert field as
untrusted input, both in the prompt and on the page, and write the hostile
hostname test before the feature. It must run without an API key.
```

Tag it `v0.4`.

---

## Stage 5: Write-up

**Goal:** a recruiter gets it in 30 seconds, and an engineer can run it in five minutes.

**README, in this order**

1. One sentence on what it is, then the demo GIF.
2. The before-and-after results table.
3. Quick start: clone, start the lab, run one attack.
4. How each detector works, with its ATT&CK ID.
5. **What it misses**, and how you would evade it.
6. How it was measured, including the dataset's known problems.
7. A short note on how you used Claude Code.

**Also**

- A one-page design write-up on the hardest call you made.
- Pin the repo and fill in your GitHub profile README, which is still the default template.
- A resume bullet. Fill in the brackets from `make eval`:
  > Built a network intrusion detection lab in Python and Docker; cut false alerts from [X] to [Y] per hour and raised port-scan recall from [A]% to [B]%, measured on lab captures and CIC-IDS2017.
- A LinkedIn post told as a story: you tested your own detector, it raised 171 alerts on 200 normal connections and missed a 1,000-port scan, and here is what you changed.

**Done when**

- [ ] Someone else follows the quick start on their own machine without asking you anything.
- [ ] Every number traces back to `make eval`.
- [ ] You can explain every detector out loud without looking at the code.

**Prompt**

```
Read CLAUDE.md and PLAN.md. We are doing Stage 5 only.

Draft the README in the order PLAN.md gives, taking every number from the eval
output. Then act as a skeptical security interviewer: ask me ten questions about
this project, one at a time, wait for my answers, and tell me honestly where I am
weak. Include at least three on how I would evade my own detectors.
```

Tag it `v1.0`.

---

## References

- CIC-IDS2017: https://www.unb.ca/cic/datasets/ids-2017.html
- Engelen, Rimmer and Joosen (2021), problems in CIC-IDS2017: https://doi.org/10.1109/SPW53761.2021.00009
- Liu et al. (2022), errors in CIC-IDS2017, code: https://github.com/GintsEngelen/CNS2022_Code
- ATT&CK: https://attack.mitre.org/techniques/T1046 and https://attack.mitre.org/techniques/T1557/002
- Claude structured outputs: https://platform.claude.com/docs/en/build-with-claude/structured-outputs
