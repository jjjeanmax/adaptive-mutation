"""Export publication figures from the pinned original-archive diagnosis only."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

RECEIPT_SHA256 = "16a03b60b4f3188d98bb211c6f7f024a2580124e0b9cea2888bf2daa7b32ea37"


def export(receipt, output):
    raw = Path(receipt).read_bytes()
    if hashlib.sha256(raw).hexdigest() != RECEIPT_SHA256:
        raise ValueError("original reviewed archive diagnosis pin required")
    data = json.loads(raw); rows = data["selected_results"]
    def selected(profile, subset, partition="primary"):
        matches = [r for r in rows if r["series"] == "r06" and r["profile"] == profile
            and r["subset"] == subset and r["partition"] == partition]
        if len(matches) != 1: raise ValueError("one exact archived result required")
        return matches[0]
    normal = [selected("S0:"+name, "all") for name in ("nominal", "higher_legit", "slower_agent")]
    stable, transition = selected("all", "stable"), selected("all", "transition")
    out = Path(output)
    if out.exists(): raise ValueError("new exclusive figure directory required")
    out.mkdir(parents=True)
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "svg.fonttype": "none",
        "axes.spines.top": False, "axes.spines.right": False})
    figure, axes = plt.subplots(1, 2, figsize=(12, 4.6), gridspec_kw={"width_ratios": [1.55, 1]})
    x = np.arange(3); correct = np.array([r["correct"]/r["known"]*100 for r in normal])
    active = np.array([r["normal_active_labels"]/r["normal_known"]*100 for r in normal])
    refused = np.array([r["abstentions_known"]/r["known"]*100 for r in normal])
    axes[0].bar(x, correct, color="#b7c9d6", label="Верный q₀")
    axes[0].bar(x, active, bottom=correct, color="#c76a4d", label="Ложная активная метка q₁–q₅")
    axes[0].bar(x, refused, bottom=correct+active, color="#f0d393", label="Отказ")
    axes[0].set_xticks(x, ["Номинальная\nнагрузка", "Повышенная\nштатная нагрузка", "Профиль\nslower_agent"])
    axes[0].set_ylim(0, 108); axes[0].set_ylabel("Доля окон, %")
    axes[0].set_title("А. S0: атакующий агент отсутствует", loc="left", fontweight="bold", fontsize=11)
    for i, row in enumerate(normal):
        axes[0].text(i, 103, "n = "+str(row["known"]), ha="center", fontsize=9)
        axes[0].text(i, correct[i]/2, f"{correct[i]:.2f}%", ha="center")
        if active[i] > 5:
            axes[0].text(i, correct[i]+active[i]/2, f"{active[i]:.2f}%\n({row['normal_active_labels']} окон)", ha="center", color="white", fontsize=9)
    axes[0].legend(loc="lower left", bbox_to_anchor=(0, -0.39), fontsize=9, frameon=False)
    values = [stable["accuracy_abstentions_as_miss"]*100, transition["accuracy_abstentions_as_miss"]*100]
    axes[1].bar([0, 1], values, width=.58, color=["#547b94", "#c76a4d"])
    axes[1].set_xticks([0, 1], ["Устойчивые\nнепустые окна", "Окна\nс переходом"])
    axes[1].set_ylim(0, 108); axes[1].set_ylabel("Верные решения, %; отказы — ошибки")
    axes[1].set_title("Б. Все сценарии и три профиля", loc="left", fontweight="bold", fontsize=11)
    for i, row in enumerate((stable, transition)):
        axes[1].text(i, values[i]+2, f"{values[i]:.2f}%\nn = {row['known']}", ha="center", fontsize=10)
    figure.suptitle("Архив r06, P1-reaction: нагрузка и переходные окна", fontsize=13, fontweight="bold")
    figure.subplots_adjust(left=.075, right=.985, top=.84, bottom=.28, wspace=.4)
    figure.text(.075, .015, "Контролируемый loopback; исходные метки и решения сохранены. Доля активных меток по окнам не является FPR корпоративных инцидентов.", fontsize=8, color="#444444")
    files = []
    for suffix in ("png", "svg", "pdf"):
        target = out/("r06-error-diagnosis."+suffix); figure.savefig(target, dpi=300)
        files.append({"name": target.name, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()})
    plt.close(figure)
    manifest = {"schema_version": 1, "kind": "original_r06_diagnosis_figure_export", "input_sha256": RECEIPT_SHA256,
        "plot_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "files": files, "new_measurement": False, "old_labels_or_predictions_changed": False,
        "empty_window_count_omitted_from_panel_b_but_retained_in_report": selected("all", "empty")["known"]}
    (out/"manifest.json").write_text(json.dumps(manifest, indent=2)+"\n", encoding="utf8")
    return manifest


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--receipt",required=True);parser.add_argument("--output",required=True)
    args=parser.parse_args();print(json.dumps(export(args.receipt,args.output)))
