# Getting CIC-IDS2017

The dataset is not in this repo. It is made by the Canadian Institute for Cybersecurity, University of New Brunswick: <https://www.unb.ca/cic/datasets/ids-2017.html>. The download page asks for your name, email and employer.

You need the raw captures for two days:

| File | Size (bytes) | SHA-256 | Used for |
|---|---:|---|---|
| `Friday-WorkingHours.pcap` | 8,839,309,056 | HASH_FRIDAY | recall on port scans |
| `Monday-WorkingHours.pcap` | 10,822,507,416 | HASH_MONDAY | false alerts on normal traffic |

The results in this repo used the copies at <https://huggingface.co/datasets/bencorn/CICIDS2017>. Two other public mirrors list files with the same size and hash. I have not compared them with the files from UNB itself.

Put both files in one folder, then run this (needs Linux or WSL, and `tcpdump`):

```
make eval-cic CIC=~/cic
```

## What it can and can't show

- **Friday, July 7** has 27 published port-scan windows in the afternoon. **Monday, July 3** is normal traffic only.
- The dataset has **no ARP spoofing, ping flood or DNS tunnelling** in its schedule. Those are scored only in the lab.
- Published studies found mistakes in the dataset's labels and flow features (Engelen et al. 2021, Liu et al. 2022). This project uses the raw packets and the published attack schedule, never the CSV files.
- The schedule is in local time, UTC-3, and only to the minute. Time to detect is not reported for this reason.
- The sensor sees the attacker as `172.16.0.1`, because the traffic passes through a firewall that rewrites addresses.

## Citations

- Sharafaldin, Lashkari and Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
- Engelen, Rimmer and Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study", 2021. <https://doi.org/10.1109/SPW53761.2021.00009>
- Liu et al., "Error Prevalence in NIDS datasets", IEEE CNS 2022. <https://github.com/GintsEngelen/CNS2022_Code>
