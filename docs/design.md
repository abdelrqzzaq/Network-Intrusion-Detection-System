# The hardest call: where to set the port-scan limit

A port scanner tries many ports on one machine. So the detector counts how many different ports one source tries on one target within a minute, and alerts at a limit. The hard part is the limit.

## Why ports, not packets

The original version counted SYN packets per source and never reset the count. Any busy computer passed 30 in the end, so it raised 171 alerts on 200 ordinary HTTPS connections. All 200 of those went to one port. Counting different ports separates the two cases: a scan is about variety, not volume.

## What pulls the limit down

A patient attacker. The lab's slow scan tries one port every 5 to 8 seconds, so a one-minute window holds at most 12. On the tuning captures, a limit of 8 caught every SYN scan, slow ones included.

## What pulls it up

Harmless programs that use many ports. Passive FTP opens a new port for every file. The lab copies this with a client that makes up to 20 small transfers in a batch. Here is what each limit did on the tuning captures:

| Limit | SYN scans caught | False alerts per hour |
|---:|---:|---:|
| 8 | 100% | 3.0 |
| 12 | 62% | 4.0 |
| 20 | 50% | 7.9 |
| **25** | **50%** | **1.0** |
| 30 | 50% | 0.0 |

Half of those scans were slow ones, so 50% means every normal-speed scan was caught and every slow one was missed.

False alerts rise before they fall. At very low limits, separate false alarms run together into one long alert, which counts once. So the 3.0 at a limit of 8 is worse than it looks: the alert is open for longer.

## The choice

The rule was fixed before the final scoring: get every row of the table in `PLAN.md` right, allow at most one false alert an hour, catch as much as possible within that, and take the middle of what is left. The table includes a 29-port scan, which rules out 30 and above. That left only 25.

The cost is plain. On the final captures the detector missed **all ten slow scans**. I accepted that because an analyst who gets several false alarms an hour stops reading them, and then the fast scans are missed too.

## What would do better

Lowering this limit is the wrong fix. A slow scan differs from FTP in other ways: most of its ports are closed, and it never sends data. A second detector could count *failed* connections over an hour instead of a minute. The sweep detector already tracks failed connections, so the pieces exist.

## How I would get past it

Try 24 ports a minute. All 1,000 common ports would take about 42 minutes. Or split the scan across two machines and take half that.

All figures come from `make eval`; the tuning figures are in [`eval/results/results.json`](../eval/results/results.json) under `sweeps`.
