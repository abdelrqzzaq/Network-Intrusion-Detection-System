# NIDS Detection Lab

Build plan: `PLAN.md`. Work on one stage at a time.

Run tests: `python -m pytest` (setup: `pip install -e ".[dev]"`). Thresholds live only in `nids/config.toml`.
`legacy/nids_original.py` is the frozen "before" version used for comparison. Do not change it.

Dashboard tests: `python -m pytest -m "browser or not lab" tests/test_dashboard.py tests/test_dashboard_page.py`. Every alert field is untrusted: `textContent` on the page, labelled JSON in the prompt.

Lab checks: `make lab-up && make lab-test` (Linux or WSL, needs Docker). `lab/guard.py` limits are fixed in code on purpose; never loosen them.

## Ground rules

- **Attack traffic stays in the lab.** Attacks run only on the isolated Docker network or as packets written to pcap files. Never against campus, home, work or public addresses.
- **One stage at a time.** Plan first, wait for approval, then build.
- **Failing test first.** Every bug gets a test that fails before the fix.
- **No invented numbers.** Every figure in the README comes from a command in the repo.
- **Abdel owns the detection logic.** For each detector, Claude explains the signal, the threshold and how an attacker would evade it. Abdel reviews it before merging.
- **Misses are reported.** A known blind spot goes in the README, not under the rug.

