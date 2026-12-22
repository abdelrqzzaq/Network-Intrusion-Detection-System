"""The two charts in the README."""
import matplotlib

matplotlib.use("svg")
import matplotlib.pyplot as plt  # noqa: E402

INK, MUTED, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BEFORE, AFTER = "#c2c2c2", "#257de0"

plt.rcParams.update({
    "font.family": "sans-serif", "font.size": 10, "text.color": INK, "axes.labelcolor": MUTED,
    "axes.edgecolor": AXIS, "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False,
    "axes.spines.right": False, "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left",
    "svg.hashsalt": "nids", "figure.facecolor": "white",
})


def _save(figure, path):
    figure.savefig(path, metadata={"Date": None}, bbox_inches="tight", pad_inches=0.2)
    plt.close(figure)


def _bars(axis, labels, before, after, text):
    """Paired horizontal bars, each labelled with its value."""
    for offset, values, color in ((0.19, before, BEFORE), (-0.19, after, AFTER)):
        places = [len(labels) - 1 - i + offset for i in range(len(labels))]
        axis.barh(places, [v or 0 for v in values], height=0.34, color=color)
        for place, value in zip(places, values):
            axis.annotate(text(value), (value or 0, place), xytext=(5, 0), textcoords="offset points",
                          va="center", fontsize=9, color=INK)
    axis.set_yticks(range(len(labels)), labels[::-1])
    axis.tick_params(length=0)
    axis.spines["bottom"].set_visible(False)
    axis.set_xticks([])


def before_after(final, detectors, path):
    figure, (left, right) = plt.subplots(1, 2, figsize=(9.5, 3.6), width_ratios=[1, 1])
    labels = list(detectors.values())
    pick = lambda version, measure: [final[version][d][measure] for d in detectors]
    _bars(left, labels, pick("old", "recall"), pick("new", "recall"), lambda v: f"{v:.0%}")
    left.set_xlim(0, 1.15)
    left.set_title("Attacks caught (higher is better)", pad=12)
    old, new = pick("old", "false_alerts_per_hour"), pick("new", "false_alerts_per_hour")
    _bars(right, labels, old, new, lambda v: f"{v:,.1f}")
    right.set_xlim(0, max(old + new) * 1.2 or 1)
    right.set_title("False alerts per hour (lower is better)", pad=12)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (BEFORE, AFTER)]
    figure.legend(handles, ["Original nids.py", "This version"], loc="lower center", ncols=2, frameon=False,
                  bbox_to_anchor=(0.5, -0.08))
    figure.tight_layout(w_pad=3)
    _save(figure, path)


def _line(sweep):
    """The setting on the x axis, and the points where every other setting is as configured."""
    setting = next(iter(sweep["in_config"]))
    fixed = {k: v for k, v in sweep["in_config"].items() if k != setting}
    return setting, [p for p in sweep["points"] if all(p[0][k] == v for k, v in fixed.items())]


def thresholds(sweeps, path):
    """One column per threshold: recall on top, false alerts below, never on one axis."""
    figure, axes = plt.subplots(2, len(sweeps), figsize=(3.1 * len(sweeps), 4.8), sharex="col", sharey="row")
    peak = max(p[2] for s in sweeps.values() for p in _line(s)[1]) or 1
    for column, (title, sweep) in enumerate(sweeps.items()):
        setting, points = _line(sweep)
        x = [p[0][setting] for p in points]
        for row, (index, name) in enumerate(((1, "Attacks caught"), (2, "False alerts per hour"))):
            axis = axes[row][column]
            axis.plot(x, [p[index] for p in points], color=AFTER, linewidth=2, marker="o", markersize=5,
                      markeredgecolor="white", markeredgewidth=1, clip_on=False, zorder=3)
            axis.axvline(sweep["in_config"][setting], color=INK, linewidth=1)
            axis.grid(axis="y", color=GRID, linewidth=0.8)
            axis.set_axisbelow(True)
            axis.tick_params(length=0)
            if column == 0:
                axis.set_ylabel(name)
        top, bottom = axes[0][column], axes[1][column]
        top.set_xscale("log")
        shown = x[::2] if len(x) > 6 else x
        bottom.set_xticks(shown, [str(v) for v in shown], fontsize=8)
        bottom.minorticks_off()
        top.set_ylim(0, 1.05)
        top.yaxis.set_major_formatter(lambda v, _: f"{v:.0%}")
        bottom.set_ylim(0, peak * 1.1)
        top.set_title(title.replace(": ", "\n"), fontsize=10, pad=20)
        top.annotate(f"in use: {sweep['in_config'][setting]}", (sweep["in_config"][setting], 1), xycoords=("data", "axes fraction"),
                     xytext=(0, 4), textcoords="offset points", ha="center", fontsize=8, color=INK)
        bottom.set_xlabel("Threshold")
    figure.tight_layout(w_pad=1.5)
    _save(figure, path)
