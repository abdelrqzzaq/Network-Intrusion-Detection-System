# How the detectors are scored

These rules were written before any results were looked at, with two changes made after the first look at the tuning captures and before any final result: step 1 of the threshold rule was added, and more attack captures were recorded in both sets because some cases had only one example.

## Definitions

- **Attack:** one line in a capture's `truth.jsonl`. It has a start, an end, a detector that should catch it, and the addresses an alert must name.
- **Matching alert:** an alert from the right detector, naming one of those addresses, that was active at some point between the attack's start and 5 seconds after its end.
- **Caught:** an attack with at least one matching alert. Ten matching alerts still count as one catch.
- **Miss:** an attack with no matching alert.
- **True alert:** an alert that matches an attack.
- **False alert:** any other alert, including one from the wrong detector during an attack.

## Measures

| Measure | How it is worked out |
|---|---|
| Recall | attacks caught ÷ attacks |
| Precision | true alerts ÷ all alerts, over every capture |
| Alerts per caught attack | true alerts ÷ attacks caught. Precision alone would reward a detector that raises 900 alerts for one scan |
| False alerts per hour | false alerts in normal-only captures ÷ hours of normal-only capture |
| Time to detect | first matching alert minus the start of the attack; the median is reported |

## Two sets of captures

`captures/tune` is for choosing thresholds. `captures/final` is for the reported score. They use different seeds, so speeds, sizes and timing differ. Thresholds are never changed because of a final result.

## Choosing thresholds

For each threshold, on the tuning captures only:

1. Drop any value that gets a row of the table in `PLAN.md` wrong. For example, the port threshold must stay below 30 to catch the 29-port scan.
2. Keep the values with at most one false alert per hour, over everyday and awkward normal traffic together. If there are none, keep the values with the fewest.
3. Of those, keep the values with the best recall.
4. If several are left, take the middle one, so there is margin on both sides.

`make eval` applies this rule and reports whether `nids/config.toml` agrees with it.

## What this can't tell you

- Counting false alerts favours very low thresholds a little. When a threshold is so low that a false alert never ends, an hour of it still counts as one.
- The attacks and the normal traffic both come from scripts in this repo. Real networks are messier, so expect more false alarms than the lab shows.
- The lab has one target, so sweeps across many hosts are only covered by unit tests.
- The original detector never forgets, so its false alarm rate keeps growing with time. Ten-minute captures flatter it.
