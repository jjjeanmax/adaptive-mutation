"""Render the public retrospective DEV timeline; no private/raw inputs or fit.

Run from any directory with the repository's matplotlib environment. All event,
proof and horizon epochs come from the public report's native_child_timeline.
The graphic represents one reviewed child session, not classifier performance.
"""
from pathlib import Path
import argparse
import hashlib
import json
import math

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch, Rectangle
from matplotlib.ticker import MultipleLocator

HERE = Path(__file__).resolve().parent
DEFAULT_REPORT = HERE.parent / "deployment/corporate-cohort-v4/validation/common20-retrospective-phase-annotation-20261108.json"


def interval(value, name):
    if not (type(value) is list and len(value) == 2 and
            all(type(v) in (int, float) and math.isfinite(v) for v in value) and value[0] <= value[1]):
        raise ValueError("finite ordered report interval required: " + name)
    return tuple(value)


def render(report_path=DEFAULT_REPORT, output_directory=HERE):
    raw = Path(report_path).read_bytes()
    report, report_sha = json.loads(raw), hashlib.sha256(raw).hexdigest()
    timing = report["native_child_timeline"]
    q4 = interval(timing["q4_entry_bracket"], "q4_entry_bracket")
    q5 = interval(timing["q5_entry_bracket"], "q5_entry_bracket")
    horizon = interval(timing["observation_horizon_bracket"], "observation_horizon_bracket")
    proof4, proof5 = timing["q4_first_proof_complete_epoch"], timing["q5_first_proof_complete_epoch"]
    if not (all(type(v) in (int, float) and math.isfinite(v) for v in (proof4, proof5))
            and q4[1] < q5[0] <= q5[1] < horizon[0] <= horizon[1]
            and proof4 >= q4[1] and proof5 >= q5[1]):
        raise ValueError("report phase/proof/horizon chronology is inconsistent")
    # Use one clearly declared plotting origin, never move the phase to proof.
    t0 = math.floor(q4[0])
    x4, x5, end = [tuple(v - t0 for v in span) for span in (q4, q5, horizon)]
    p4, p5 = proof4 - t0, proof5 - t0
    xmax = math.ceil(max(p4, p5, end[1])) + .25
    blue, green, ink = "#2463A6", "#168477", "#243447"
    uncertainty, unknown = "#E9BA68", "#EDF0F3"
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                         "axes.edgecolor": "#CDD3DB", "text.color": ink,
                         "axes.labelcolor": ink, "xtick.color": ink,
                         "svg.fonttype": "none", "svg.hashsalt": "lab02-common20-phase-timing-v1"})
    fig, ax = plt.subplots(figsize=(8, 4), facecolor="white")
    fig.subplots_adjust(left=.14, right=.97, bottom=.29, top=.75)
    ax.set_facecolor("white")
    lane, height = 1., .34
    ax.add_patch(Rectangle((-.25, lane-height/2), xmax+.25, height,
                           facecolor=unknown, edgecolor="none", zorder=1))
    for lower, upper, color, label in ((x4[1], x5[0], blue, "q₄"), (x5[1], end[0], green, "q₅")):
        ax.add_patch(Rectangle((lower, lane-height/2), upper-lower, height,
                               facecolor=color, edgecolor="none", zorder=2))
        ax.text((lower+upper)/2, lane, label, color="white", ha="center", va="center",
                fontsize=12, fontweight="bold", zorder=4)
    # Actual uncertainty widths are preserved; very narrow entry brackets may
    # appear as hairlines. No artificial widening changes the observed timing.
    for span in (x4, x5, end):
        ax.axvspan(*span, color=uncertainty, alpha=.24, linewidth=0, zorder=0)
        ax.add_patch(Rectangle((span[0], lane-height/2), span[1]-span[0], height,
                               facecolor=uncertainty, edgecolor="none", zorder=3))
        ax.vlines(span, lane-height/2, lane+height/2, color="#B5802E", linewidth=.65, zorder=4)
    ax.axvline(end[0], color="#A96D27", linestyle=(0, (3, 3)), linewidth=1, zorder=1)
    ax.annotate("Горизонт наблюдения\nне закрытие сессии", xy=(end[0], lane+height/2),
                xytext=(end[0]+.3, 1.57), ha="left", va="bottom", fontsize=9,
                color="#80541F", arrowprops={"arrowstyle": "-", "color": "#A96D27", "lw": .8})
    ax.text((end[1]+xmax)/2, lane, "unknown", color="#677586", ha="center", va="center", fontsize=9)
    for occurrence, proof, y, color, label in ((x4, p4, .26, blue, "q₄"), (x5, p5, -.37, green, "q₅")):
        ax.plot([occurrence[1], occurrence[1]], [lane-height/2, y], color=color,
                linestyle=(0, (2, 3)), linewidth=.9, alpha=.6)
        ax.annotate("", xy=(proof, y), xytext=(occurrence[1], y),
                    arrowprops={"arrowstyle": "->", "color": color, "lw": 1.5})
        ax.scatter([proof], [y], marker="D", s=33, color=color, edgecolors="white", linewidth=.7, zorder=5)
        delay = proof-occurrence[1]
        ax.text((occurrence[1]+proof)/2, y+.13, "Δдоказательства ≈ " + f"{delay:.2f}".replace(".", ",") + " с",
                ha="center", va="bottom", color=color, fontsize=9)
    ax.set_yticks([lane, .26, -.37], ["Фаза", "Доказ. q₄", "Доказ. q₅"])
    ax.tick_params(axis="y", length=0, pad=9)
    ax.set_xlim(-.25, xmax)
    ax.set_ylim(-.65, 1.9)
    ax.xaxis.set_major_locator(MultipleLocator(1))
    ax.set_xlabel(f"Секунды после t₀ = {t0}", labelpad=7)
    ax.grid(axis="x", color="#E7EBF0", linewidth=.65, zorder=0)
    ax.spines[["top", "right", "left"]].set_visible(False)
    fig.text(.10, .94, "COMMON20: активность и доступность доказательств", fontsize=13,
             color=ink, fontweight="bold", va="top")
    fig.text(.10, .865, "INTERNAL · одна дочерняя сессия · ретроспективная DEV-разметка", fontsize=9.5,
             color="#647387", va="top")
    handles = [Patch(color=blue, label="q₄: удалённая сессия"), Patch(color=green, label="q₅: локальный сбор"),
               Patch(facecolor=uncertainty, alpha=.5, label="Неопределённая граница")]
    fig.legend(handles=handles, loc="lower left", bbox_to_anchor=(.085, .105), ncol=3,
               frameon=False, fontsize=8.5, handlelength=1.25, columnspacing=1.7)
    fig.text(.10, .075, "Показана доступность исходных доказательств, не онлайн-допуск или вывод модели.",
             fontsize=8.1, color="#596777", va="top")
    fig.text(.10, .03, "Вне подтверждённых интервалов — unknown. Рисунок не измеряет точность оценивателя.",
             fontsize=8.1, color="#596777", va="top")
    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)
    stem = output_directory / "article2_common20_phase_timing"
    description = ("One reviewed native child session; source proof availability is not online inference. "
                   "Observation horizon is not actual server close. Public report SHA256=" + report_sha)
    with stem.with_suffix(".svg").open("w", encoding="utf-8", newline="\n") as stream:
        fig.savefig(stream, format="svg", metadata={"Date": None, "Description": description})
    svg_path = stem.with_suffix(".svg")
    svg_path.write_bytes(("\n".join(line.rstrip() for line in
                          svg_path.read_text(encoding="utf-8").splitlines()) + "\n").encode("utf-8"))
    fig.savefig(stem.with_suffix(".png"), dpi=200, metadata={"Description": description})
    plt.close(fig)
    return {"report_sha256_raw": report_sha, "plot_origin_epoch": t0,
            "svg": str(stem.with_suffix(".svg")), "png": str(stem.with_suffix(".png"))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--output-directory", type=Path, default=HERE)
    options = parser.parse_args()
    print(json.dumps(render(options.report, options.output_directory), ensure_ascii=False))
