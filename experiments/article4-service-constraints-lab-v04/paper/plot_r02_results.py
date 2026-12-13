"""Exact per-window budget figure from the completed r02 evaluation.

The immutable raw client operations are used to reconstruct e and X1.  They
are checked against the recorded outcomes, evaluation schedule, server issue
events and independently produced CSV.  Horizontal offsets are fixed by the
family/dependency order; no ordinate is moved and no random jitter is used.
"""

from __future__ import annotations

from collections import defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D


ROOT = Path(__file__).resolve().parent
LAB = next(candidate for candidate in (
    ROOT.parent / "lab04_execution" / "r02",
    ROOT.parent / "r02",
) if candidate.is_dir())
SOURCE = LAB / "data" / "evaluation"
CSV = LAB / "analysis" / "evaluation" / "episodes.csv"
OUT = ROOT / "figures_v08"
SPENT = [0, 2, 4, 5]
POLICIES = ["full", "no_limits", "keep"]
DEPENDENCIES = ["E", "S", "ES"]
FAMILIES = ["E_more", "S_more"]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_and_verify():
    plan = json.loads((LAB / "plan.json").read_text())
    manifest = json.loads((SOURCE / "run_manifest.json").read_text())
    assert manifest["stage"] == "evaluation" and manifest["finished_utc"]
    assert manifest["completed_episodes"] == 144
    assert manifest["plan_sha256"] == sha(LAB / "plan.json")
    assert plan["operations"] == 200 and plan["prefix_operations"] == 40
    assert plan["loads"] == {"reference": 160, "shifted": 240}
    assert plan["limits"]["strict"][0] == 4
    with CSV.open(encoding="utf-8", newline="") as handle:
        analysis_rows = list(csv.DictReader(handle))
    assert len(analysis_rows) == 144
    analysis = {row["id"]: row for row in analysis_rows}
    assert len(analysis) == 144 and all(r["valid_data"] == "True" for r in analysis_rows)

    records, hashes, specs = [], {}, []
    paths = sorted(SOURCE.glob("episode-*.json.gz"))
    assert len(paths) == 144
    for path in paths:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            row = json.load(handle)
        hashes[path.name] = sha(path)
        specs.append(row["spec"])
        operations = sorted(row["operations"], key=lambda operation: operation["index"])
        assert [o["index"] for o in operations] == list(range(200))
        sent = defaultdict(list)
        for event in row["server"]["events"]:
            if event["event"] == "response_sent":
                sent[(event.get("role"), event.get("path"), event.get("request_id"))].append(event)
        actual_success = []
        for operation in operations:
            deadline = operation["scheduled_ns"] + round(plan["operation_timeout_s"] * 1e9)
            assert operation["deadline_ns"] == deadline
            for call in operation["calls"]:
                assert call["deadline_ns"] == deadline
                assert call["within_deadline"] == (call["end_ns"] <= deadline)
            documents = [call for call in operation["calls"] if call["path"] == "/document"]
            assert len(documents) <= 1
            success = False
            if documents:
                document = documents[0]
                body = document.get("body") or {}
                success = bool(document["end_ns"] <= deadline and document["status"] == 200
                               and body.get("payload") == "lab04-fixture-v1"
                               and body.get("episode_id") == row["id"])
                if success:
                    evidence = sent[("legitimate", "/document", operation["request_id"])]
                    assert len(evidence) == 1 and evidence[0]["fixture_issued"]
                    assert evidence[0]["status"] == 200
            assert operation["success"] == success
            actual_success.append(success)

        e = sum(not ok for ok in actual_success[:40])
        x1 = sum(not ok for ok in actual_success[40:])
        assert e == row["spent_errors"] and x1 == row["X"][0]
        assert row["total_errors"] == e + x1
        assert row["limits"][0] == 4 - e
        checked = analysis[row["id"]]
        assert int(checked["spent_errors"]) == e and int(checked["X_new_errors"]) == x1
        assert int(checked["residual_error_budget"]) == 4 - e
        assert checked["policy"] == row["spec"]["policy"]
        assert checked["load"] == row["spec"]["load"]
        records.append({
            "id": row["id"], "load": row["spec"]["load"],
            "rate": plan["loads"][row["spec"]["load"]],
            "policy": row["spec"]["policy"], "family": row["spec"]["family"],
            "dependency": row["spec"]["dependency"], "action": row["action"],
            "assigned_K": row["spec"]["prefix_failure_target"],
            "e": e, "X1": x1, "B": 4 - e,
        })

    assert specs == manifest["schedule"]
    assert len({r["id"] for r in records}) == 144
    assert all(r["e"] == r["assigned_K"] for r in records)
    for load in plan["loads"]:
        for e in SPENT:
            for policy in POLICIES:
                group = [r for r in records if r["load"] == load and r["e"] == e and r["policy"] == policy]
                assert len(group) == 6
                assert {(r["family"], r["dependency"]) for r in group} == {
                    (family, dependency) for family in FAMILIES for dependency in DEPENDENCIES}
    assert all(r["X1"] == 0 for r in records if r["policy"] == "keep")
    return plan, records, hashes


def plot(plan, records, hashes):
    OUT.mkdir(exist_ok=True)
    plt.rcParams.update({
        "font.family": "Liberation Serif", "font.size": 11,
        "svg.fonttype": "none", "mathtext.fontset": "stix",
        "axes.linewidth": 0.8, "xtick.labelsize": 10.5, "ytick.labelsize": 10.5,
    })
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 4.0), sharey=True)
    fig.subplots_adjust(left=0.085, right=0.985, top=0.91, bottom=0.265, wspace=0.14)
    offsets = [-0.19, -0.114, -0.038, 0.038, 0.114, 0.19]
    centers = {"full": -0.25, "no_limits": 0.25}
    points = []
    groups = []
    for letter, ax, (load, rate) in zip(["а", "б"], axes, plan["loads"].items()):
        # e is a discrete grouping factor.  Each step is exactly B=4-e in
        # its group, so horizontal point separation cannot imply a different
        # numeric limit for an otherwise identical measured e.
        ax.axvspan(2.5, 3.5, color="#f1f1f1", linewidth=0, zorder=0)
        ax.axhline(0, color="#929292", linewidth=0.85, zorder=1)
        ax.stairs([4 - e for e in SPENT], [-0.5, 0.5, 1.5, 2.5, 3.5],
                  baseline=None, color="#404040", linewidth=1.05,
                  linestyle=(0, (4, 3)), zorder=2)
        for group_x, e in enumerate(SPENT):
            exact = {policy: sorted(r["X1"] for r in records
                                    if r["load"] == load and r["e"] == e and r["policy"] == policy)
                     for policy in POLICIES}
            groups.append({"load": load, "rate": rate, "e": e, "B": 4 - e, "X1": exact})
            for policy in ["full", "no_limits"]:
                group = sorted((r for r in records
                                if r["load"] == load and r["e"] == e and r["policy"] == policy),
                               key=lambda r: (FAMILIES.index(r["family"]), DEPENDENCIES.index(r["dependency"])))
                for offset, row in zip(offsets, group):
                    px = group_x + centers[policy] + offset
                    ax.scatter([px], [row["X1"]], marker="o", s=10.5,
                               facecolors="#111111" if policy == "full" else "white",
                               edgecolors="#111111", linewidths=0.60, zorder=4)
                    points.append({**row, "categorical_x": group_x, "plot_x": px})
        ax.text(3.43, 9.35, "При $e=5$ предел\nнарушен до решения",
                fontsize=9.4, ha="right", va="top", linespacing=1.15)
        ax.set_title(f"{letter}) Нагрузка {rate} операций/с", fontsize=11, pad=9)
        ax.set_xticks(range(4), [str(e) for e in SPENT])
        ax.set_yticks([-1, 0, 2, 4, 6, 8, 10])
        ax.set_xlim(-0.56, 3.56)
        ax.set_ylim(-1.48, 10.75)
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(direction="out", length=3, width=.7)
        ax.grid(axis="y", color="#dedede", linewidth=.45, zorder=0)
        ax.set_axisbelow(True)
    axes[0].set_ylabel(r"Новые ошибки после решения $X_1$", fontsize=11, labelpad=5)
    fig.supxlabel(r"Ошибки до решения $e$", fontsize=11, y=0.151)
    handles = [
        Line2D([], [], color="none", marker="o", markerfacecolor="#111111",
               markeredgecolor="#111111", markersize=4.2, label="Полный алгоритм"),
        Line2D([], [], color="none", marker="o", markerfacecolor="white",
               markeredgecolor="#111111", markersize=4.2, label="Без числовых пределов"),
        Line2D([], [], color="#929292", linewidth=.85, label=r"Сохранение: $X_1=0$"),
        Line2D([], [], color="#404040", linewidth=1.05, linestyle=(0, (4, 3)),
               label=r"Остаток бюджета $B=4-e$"),
    ]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.53, 0.015), ncol=2,
               frameon=False, fontsize=10.1, handlelength=2.0, columnspacing=2.0,
               labelspacing=.45, borderaxespad=0)
    for suffix in ["png", "svg"]:
        fig.savefig(OUT / f"budget_results.{suffix}", dpi=300, facecolor="white")
    plt.close(fig)
    assert len(points) == 96
    caption = (
        "Рисунок 5 — Новые ошибки после решения при опорной и повышенной нагрузке. "
        "Каждая точка соответствует одному исполнению: в каждой группе измеренного e "
        "показаны по шесть окон полного алгоритма и контроля без числовых пределов "
        "(два семейства гипотез и три зависимости дополнительного клиента). "
        "Всего изображены 96 индивидуальных наблюдений; горизонтальные смещения "
        "только разделяют точки. Для сохранения конфигурации во всех 48 окнах X₁=0, "
        "что обозначено тонкой линией. Пунктир показывает точный остаток бюджета "
        "B=4−e в каждой группе. При e=5 предел полного окна нарушен до решения; "
        "нулевое число последующих ошибок не означает устранения этого нарушения."
    )
    output = {
        "caption_ru": caption, "raw_episodes_verified": 144,
        "individual_points": len(points), "points_per_policy": {"full": 48, "no_limits": 48},
        "keep_windows_at_zero": 48, "groups": groups, "points": points,
        "source_episode_sha256": hashes,
        "manifest_sha256": sha(SOURCE / "run_manifest.json"),
        "episodes_csv_sha256": sha(CSV), "plan_sha256": sha(LAB / "plan.json"),
        "horizontal_layout": "discrete e groups; fixed family/dependency offsets; unchanged y",
    }
    (OUT / "budget_results_values.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n")
    print(caption)
    for group in groups:
        print(json.dumps(group, ensure_ascii=False))
    print("Saved exact-size 7.1×4.0 inch PNG (300 dpi), SVG and values JSON:", OUT)


if __name__ == "__main__":
    plot(*load_and_verify())
