# CIC-IDS2017 results

Made by `make eval-cic`. Do not edit. How to get the data: [`eval/CIC-IDS2017.md`](../CIC-IDS2017.md).

| Measure | Before | After |
|---|---:|---:|
| Friday: scans caught, of the 5 visible in the capture | 4 (80%) | 4 (80%) |
| Friday: windows caught, of the 27 published | 8 (30%) | 4 (15%) |
| Friday afternoon: scan alerts raised | 182,940 | 4 |
| Friday afternoon: share of those that were real | 88% | 100% |
| Monday: false alerts in 8.1 hours of normal traffic | 145,497 | 0 |

## Friday, window by window

Many of the scans are not in the capture, most likely because the dataset's firewall blocked them. A window counts as visible if the attacker's address sent packets to more than 10 different ports in it.

| Published window | Ports tried, as seen in the capture | Visible | Caught, after |
|---|---:|---|---|
| firewall on, 13:55-13:57 | 5 | no | no |
| firewall on, 13:58-14:00 | 5 | no | no |
| firewall on, 14:01-14:04 | 0 | no | no |
| firewall on, 14:05-14:07 | 0 | no | no |
| firewall on, 14:08-14:10 | 0 | no | no |
| firewall on, 14:11-14:13 | 0 | no | no |
| firewall on, 14:14-14:16 | 5 | no | no |
| firewall on, 14:17-14:19 | 2 | no | no |
| firewall on, 14:20-14:21 | 0 | no | no |
| firewall on, 14:22-14:24 | 0 | no | no |
| firewall on, 14:33-14:33 | 0 | no | no |
| firewall on, 14:35-14:35 | 0 | no | no |
| nmap -sS, 14:51-14:53 | 997 | yes | yes |
| nmap -sT, 14:54-14:56 | 998 | yes | yes |
| nmap -sF, 14:57-14:59 | 0 | no | no |
| nmap -sX, 15:00-15:02 | 0 | no | no |
| nmap -sN, 15:03-15:05 | 1 | no | no |
| nmap -sP, 15:06-15:07 | 0 | no | no |
| nmap -sV, 15:08-15:10 | 999 | yes | yes |
| nmap -sU, 15:11-15:12 | 82 | yes | no |
| nmap -sO, 15:13-15:15 | 1 | no | no |
| nmap -sA, 15:16-15:18 | 0 | no | no |
| nmap -sW, 15:19-15:21 | 1 | no | no |
| nmap -sR, 15:22-15:24 | 999 | yes | yes |
| nmap -sL, 15:25-15:25 | 0 | no | no |
| nmap -sI, 15:26-15:27 | 0 | no | no |
| nmap -b, 15:28-15:29 | 0 | no | no |
