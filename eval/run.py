"""make eval: scores both detectors on the final captures and sweeps thresholds on the tuning ones.

Writes everything to eval/results/.
"""
import json
from dataclasses import asdict
from multiprocessing import Pool
from pathlib import Path

from eval import captures, charts
from eval.score import Run, score
from eval.sweep import SWEEPS, choose, table_check
from nids import config

RESULTS = Path(__file__).with_name("results")
DETECTORS = {"scan": "Port scan", "arp": "ARP spoofing", "icmp": "Ping flood", "dns": "DNS tunnel"}


def examine(job):
    """Everything we need from one capture. Runs in its own process."""
    which, name = job
    folder = captures.CAPTURES / which
    pkts = captures.packets(folder / f"{name}.pcap.gz")
    truth = captures.truth(folder / f"{name}.truth.jsonl")
    base = config.load()
    found = {"which": which, "name": name, "truth": truth, "packets": len(pkts),
             "hours": float(pkts[-1].time - pkts[0].time) / 3600}
    if which == "final":
        found["new"], found["old"] = captures.new_alerts(pkts, base), captures.old_alerts(pkts)
    else:
        found["sweeps"] = {
            title: [captures.new_alerts(pkts, sweep.config(base, point), (sweep.detector,)) for point in sweep.points]
            for title, sweep in SWEEPS.items()
            if not truth or any(map(sweep.applies, truth))}
    return found


def runs_for(found, alerts):
    return [Run(f["name"], f["hours"], [captures.attack(t) for t in f["truth"]], alerts(f)) for f in found]


def score_final(found):
    result = {}
    for version in ("old", "new"):
        runs = runs_for(found, lambda f: f[version])
        result[version] = {d: score(runs, d).summary() for d in DETECTORS} | {"all": score(runs).summary()}
        for profile in ("everyday", "awkward"):
            normal = [r for r in runs if r.name.startswith(f"normal-{profile}")]
            result[version][f"false_alerts_per_hour_{profile}"] = score(normal).summary()["false_alerts_per_hour"]
    return result


def score_sweeps(found, table_passes):
    result, current = {}, asdict(config.load())
    for title, sweep in SWEEPS.items():
        used = [f for f in found if title in f["sweeps"]]
        points = []
        for i, point in enumerate(sweep.points):
            runs = runs_for(used, lambda f: [a for a in f["sweeps"][title][i] if a.kind in sweep.kinds])
            s = score(runs).summary()
            points.append((point, s["recall"], s["false_alerts_per_hour"], table_passes[title][i]))
        chosen = choose(points)
        in_use = {name: current[sweep.section][name] for name in sweep.settings}
        result[title] = {"section": sweep.section, "attacks": s["attacks"], "points": points,
                         "chosen_by_rule": chosen, "in_config": in_use, "agrees": chosen == in_use}
    return result


def _show(value, style):
    if value is None:
        return "n/a"
    return {"percent": f"{value:.0%}", "seconds": f"{value:.1f} s", "number": f"{value:,.1f}"}[style]


def table(final):
    rows = ["| Detector | Attacks | Recall, before | Recall, after | Precision, before | Precision, after "
            "| False alerts per hour, before | False alerts per hour, after | Time to detect, after |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for key, label in (DETECTORS | {"all": "**All**"}).items():
        old, new = final["old"][key], final["new"][key]
        cells = [str(new["attacks"])]
        for measure, style in (("recall", "percent"), ("precision", "percent"), ("false_alerts_per_hour", "number")):
            cells += [_show(old[measure], style), _show(new[measure], style)]
        cells.append(_show(new["median_seconds_to_detect"], "seconds"))
        rows.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def short_table(final):
    rows = ["| Attack | Runs | Caught, before | Caught, after | False alerts per hour, before | After |",
            "|---|---:|---:|---:|---:|---:|"]
    for key, label in (DETECTORS | {"all": "**All**"}).items():
        old, new = final["old"][key], final["new"][key]
        rows.append(f"| {label} | {new['attacks']} | {_show(old['recall'], 'percent')} | {_show(new['recall'], 'percent')} "
                    f"| {_show(old['false_alerts_per_hour'], 'number')} | {_show(new['false_alerts_per_hour'], 'number')} |")
    return "\n".join(rows)


def fill_readme(name, text):
    """Replace the part of the README between two markers, so its numbers can't drift from the results."""
    readme = Path(__file__).parent.parent / "README.md"
    before, rest = readme.read_text(encoding="utf-8").split(f"<!-- {name} -->\n")
    after = rest.split(f"<!-- end {name} -->")[1]
    readme.write_text(f"{before}<!-- {name} -->\n{text}\n<!-- end {name} -->{after}", encoding="utf-8", newline="\n")


def report(results):
    final, new, old = results["final"], results["final"]["new"], results["final"]["old"]
    lines = ["# Results", "", "Made by `make eval`. Do not edit. The rules are in [`eval/README.md`](../README.md).", "",
             f"{new['all']['attacks']} attacks and {new['all']['normal_hours']:.1f} hours of normal-only traffic, "
             "from captures that were not used for tuning.", "", table(final), "",
             f"Alerts per caught attack: {_show(old['all']['alerts_per_caught_attack'], 'number')} before, "
             f"{_show(new['all']['alerts_per_caught_attack'], 'number')} after.", "",
             "False alerts per hour by kind of normal traffic:", "", "| Traffic | Before | After |", "|---|---:|---:|"]
    lines += [f"| {p.capitalize()} | {_show(old[f'false_alerts_per_hour_{p}'], 'number')} "
              f"| {_show(new[f'false_alerts_per_hour_{p}'], 'number')} |" for p in ("everyday", "awkward")]
    lines += ["", "![Recall and false alerts, before and after](before-after.svg)", "", "## Attacks still missed", ""]
    lines += [f"- `{m}`" for m in new["all"]["missed"]] or ["None in these captures."]
    lines += ["", "## Thresholds", "", "![What each threshold trades off](thresholds.svg)", "",
              "| Threshold | Chosen by the rule | In config.toml |", "|---|---|---|"]
    for title, s in results["sweeps"].items():
        lines.append(f"| {title} | {_settings(s['chosen_by_rule'])} | {_settings(s['in_config'])}"
                     f"{'' if s['agrees'] else ' (**differs**)'} |")
    return "\n".join(lines) + "\n"


def _settings(point):
    return ", ".join(f"`{name}` {value}" for name, value in point.items())


def main():
    jobs = [(which, name) for which in ("final", "tune") for name in captures.names(which)]
    jobs.sort(key=lambda job: "normal" not in job[1])  # the longest first, so no core sits idle at the end
    with Pool() as pool:
        table_passes = pool.map_async(table_check, SWEEPS, chunksize=1)
        found = sorted(pool.imap_unordered(examine, jobs), key=lambda f: f["name"])
        table_passes = dict(table_passes.get())
    results = {"final": score_final([f for f in found if f["which"] == "final"]),
               "sweeps": score_sweeps([f for f in found if f["which"] == "tune"], table_passes)}
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "results.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8", newline="\n")
    (RESULTS / "results.md").write_text(report(results), encoding="utf-8", newline="\n")
    charts.before_after(results["final"], DETECTORS, RESULTS / "before-after.svg")
    charts.thresholds(results["sweeps"], RESULTS / "thresholds.svg")
    fill_readme("results", short_table(results["final"]))
    print(report(results))


if __name__ == "__main__":
    main()
