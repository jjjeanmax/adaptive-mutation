"""Figure 13: actual r07 choices across two linked forecast versions.

This editorial script reads only the completed independent analysis. It never
imports an experiment module, starts the service, runs an analyzer, or supplies
unobserved choices. A complete successful 255-window audit and both complete
evaluation stages are required before matplotlib is imported.

Only inherited challenge histories are displayed. Steps 1--6 belong to U1 and
steps 7--12 to U2. Separate plot calls deliberately leave the phase boundary
unconnected: new calibration and qualification occurred between those phases.

Run only after the registered series and its complete independent audit finish:
    python3 paper/plot_v013_readmission.py
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
AUDIT = ROOT.parent / "r07" / "analysis_final"
OUT = ROOT / "figures_v013"
WIDTH_MM = 160.0
HEIGHT_MM = 196.0
DPI = 350
FONT_PT = 11.0
FAMILIES = ("E_more", "S_more")
POLICIES = ("readmit", "no_readmit", "keep")
MODES = ("nominal", "challenge")
ACTIONS = {"a0": 0, "aE": 1, "aS": 2}
PROVENANCE_FIELDS = (
    "analysis_sha256", "raw_analysis_sha256", "plan_sha256",
    "protocol_sha256", "registration_sha256", "source_commit", "source_sha256",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_json(path):
    require(path.is_file(), f"Нет обязательного результата аудита: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def successful_audit(report):
    return all(report.get(name) is True for name in (
        "audit_passed", "raw_audit_passed", "raw_reconstruction_matches",
    ))


def load_complete_histories():
    """Reject absent, partial, terminal, failed, or mixed-version inputs.

    These are completeness/provenance checks for the illustration, not new
    scientific outcome criteria. A negative readmission result remains valid
    input whenever both registered evaluation stages were actually completed.
    """
    summary_path = AUDIT / "summary.json"
    summary = load_json(summary_path)
    require(successful_audit(summary), "Необходим успешный независимый аудит всех измерений.")
    require(summary.get("stage") == "all"
            and summary.get("assigned_lifecycle_fully_accounted") is True,
            "Необходим завершённый аудит всей зарегистрированной серии.")
    require(summary.get("planned_windows") == 255
            and summary.get("observed_windows") == 255
            and summary.get("audited_observed_windows") == 255
            and summary.get("unexecuted_conditional_windows") == 0,
            "Рисунок требует полную ветвь из 255 окон; терминальная или неполная ветвь не изображается.")
    require(summary.get("version_readmission_outcomes", {}).get("both_version_evaluations_complete") is True,
            "Обе проверочные фазы должны быть завершены; отсутствующие точки не заменяются.")

    source_paths = [summary_path]
    all_ids = set()
    histories = {}
    for cycle in (1, 2):
        version = f"U{cycle}"
        stage_key = f"cycle{cycle:02d}/evaluation"
        stage_dir = AUDIT / stage_key
        stage_summary_path = stage_dir / "summary.json"
        episode_path = stage_dir / "episodes.json"
        report = load_json(stage_summary_path)
        rows = load_json(episode_path)
        source_paths.extend((stage_summary_path, episode_path))
        require(successful_audit(report), f"Нет успешного аудита evaluation {version}.")
        require(report.get("stage") == "evaluation" and report.get("cycle") == cycle
                and report.get("forecast_version_id") == version
                and report.get("lifecycle_status") == "evaluation_complete"
                and report.get("windows") == 72,
                f"Проверочная фаза {version} не содержит всех 72 окон.")
        require(summary.get("cycle_states", {}).get(str(cycle), {}).get("status") == "evaluation_complete",
                f"Сводка серии не подтверждает завершение {version}.")
        stage_status = summary.get("stage_status", {}).get(stage_key, {})
        require(stage_status.get("observed") == 72 and stage_status.get("status") == "evaluation_complete",
                f"Число проверочных окон {version} не совпадает с полной сводкой.")
        for field in PROVENANCE_FIELDS:
            require(field in summary and field in report and report[field] == summary[field],
                    f"Происхождение {version} отличается от полной сводки: {field}.")
        require(isinstance(rows, list) and len(rows) == 72,
                f"Файл episodes.json {version} неполон.")
        cells = Counter()
        groups = {}
        for row in rows:
            require(isinstance(row, dict) and row.get("valid_data") is True,
                    f"Непроверенный эпизод в {version}.")
            identifier = row.get("id")
            require(isinstance(identifier, str) and identifier and identifier not in all_ids,
                    f"Отсутствующий или повторный идентификатор эпизода в {version}.")
            all_ids.add(identifier)
            family, mode, policy = row.get("family"), row.get("mode"), row.get("policy")
            step = row.get("trajectory_step")
            require(family in FAMILIES and mode in MODES and policy in POLICIES
                    and type(step) is int and 1 <= step <= 6,
                    f"Неожиданная история или шаг: {identifier}.")
            require(row.get("cycle") == cycle and row.get("forecast_version_id") == version,
                    f"Эпизод принадлежит другой версии: {identifier}.")
            key = "|".join((family, mode, policy))
            require(row.get("history_key") == key and row.get("action") in ACTIONS
                    and type(row.get("mask_revoked")) is bool,
                    f"Неполная запись фактического действия или отзыва: {identifier}.")
            require(row.get("admission_sha256") == report.get("admission_sha256")
                    and isinstance(row.get("admission_sha256"), str),
                    f"Квитанция эпизода отличается от аудированной фазы: {identifier}.")
            for field in ("parent_evaluation_manifest_sha256", "parent_admission_sha256", "parent_snapshot_sha256"):
                require(field in row and field in report and row[field] == report[field],
                        f"Родительское происхождение эпизода отличается: {identifier}/{field}.")
            disturbance = row.get("disturbance", {})
            assigned = cycle == 1 and mode == "challenge" and step in (2, 3, 4)
            require(disturbance.get("assigned") is assigned
                    and disturbance.get("prescribed_delay_s") == (0.4 if assigned else 0.0),
                    f"Назначение ожидания не совпадает с зарегистрированной фазой: {identifier}.")
            if cycle == 2:
                require(disturbance.get("applied") is False and disturbance.get("applied_delay_s") == 0.0,
                        f"В U2 обнаружено исполненное ожидание: {identifier}.")
            cells[(family, mode, policy, step)] += 1
            groups.setdefault((family, mode, policy), []).append(row)
        expected = Counter((family, mode, policy, step)
                           for family in FAMILIES for mode in MODES
                           for policy in POLICIES for step in range(1, 7))
        require(cells == expected, f"В {version} есть пропущенные, повторные или чужие ячейки плана.")
        for key, group in groups.items():
            histories[(cycle, *key)] = sorted(group, key=lambda row: row["trajectory_step"])

    # Keep the actual own links when joining the two independently audited files.
    # These links confirm a version boundary, not a continuous measured interval.
    for family in FAMILIES:
        for mode in MODES:
            for policy in POLICIES:
                old = histories[(1, family, mode, policy)]
                new = histories[(2, family, mode, policy)]
                joined = old + new
                for index, row in enumerate(joined):
                    prior = joined[index - 1] if index else None
                    require(row.get("previous_own_episode_id") == (prior["id"] if prior else None)
                            and row.get("previous_mask_update_ns") == (prior["mask_update_ns"] if prior else None),
                            f"Нарушена собственная последовательность: {row['id']}.")

    return histories, {
        "source": "completed independent r07 audit",
        "source_commit": summary["source_commit"],
        "input_sha256": {str(path.relative_to(AUDIT)): sha256(path) for path in source_paths},
        "audited_windows": 255,
        "evaluation_windows": 144,
        "displayed_physical_windows": 72,
        "displayed_histories": 6,
        "shadow_choices_displayed": False,
    }


def render(histories):
    # Deliberately lazy: incomplete data fail before any plotting import/work.
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch

    plt.rcParams.update({
        "font.family": "DejaVu Serif", "font.size": FONT_PT,
        "axes.titlesize": FONT_PT, "axes.labelsize": FONT_PT,
        "xtick.labelsize": FONT_PT, "ytick.labelsize": FONT_PT,
        "svg.fonttype": "none", "svg.hashsalt": "article4-v013-r07-readmission",
    })
    styles = {
        "readmit": {"label": "С повторным допуском", "linestyle": "-", "marker": "o",
                    "color": "#171717", "markerfacecolor": "#171717", "offset": -0.12},
        "no_readmit": {"label": "Без повторного допуска", "linestyle": (0, (5, 2)), "marker": "s",
                       "color": "#5c5c5c", "markerfacecolor": "white", "offset": 0.12},
        "keep": {"label": "Сохранение конфигурации", "linestyle": (0, (1, 1.8)), "marker": "^",
                 "color": "#777777", "markerfacecolor": "white", "offset": 0.0},
    }
    family_labels = {
        "E_more": "а) Преимущество адреса",
        "S_more": "б) Преимущество привязки",
    }
    fig, axes = plt.subplots(2, 1, figsize=(WIDTH_MM / 25.4, HEIGHT_MM / 25.4),
                             sharex=True, sharey=True)
    note_artists = []
    for ax, family in zip(axes, FAMILIES):
        ax.axvspan(1.5, 4.5, facecolor="#ededed", edgecolor="none", zorder=0)
        ax.axvline(6.5, color="#555555", linestyle=(0, (2, 2)), linewidth=1.0, zorder=1)
        ax.set_title(family_labels[family], pad=9)
        ax.set_xlim(0.65, 12.35)
        ax.set_ylim(-0.34, 2.75)
        ax.set_xticks(range(1, 13))
        ax.set_yticks([0, 1, 2], [r"$a_0$", r"$a_E$", r"$a_S$"])
        ax.tick_params(axis="x", labelbottom=True)
        ax.set_ylabel("Исполненное действие", labelpad=8)
        ax.grid(axis="y", color="#d7d7d7", linewidth=0.6, zorder=0)
        for x, label in ((3.5, r"Версия $U^{(1)}$"), (9.5, r"Версия $U^{(2)}$")):
            note_artists.append(ax.text(x, 2.52, label, ha="center", va="center", fontsize=FONT_PT))
        for policy in POLICIES:
            style = styles[policy]
            for cycle in (1, 2):
                rows = histories[(cycle, family, "challenge", policy)]
                xs = [row["trajectory_step"] + 6 * (cycle - 1) for row in rows]
                ys = [ACTIONS[row["action"]] + style["offset"] for row in rows]
                # Separate calls leave a real break between own steps 6 and 7.
                ax.plot(xs, ys, linestyle=style["linestyle"], marker=style["marker"],
                        color=style["color"], markerfacecolor=style["markerfacecolor"],
                        markeredgecolor=style["color"], markeredgewidth=1.0,
                        markersize=5.2, linewidth=1.45, zorder=3)
                for x, y, row in zip(xs, ys, rows):
                    if row["mask_revoked"]:
                        ax.scatter(x, y, s=115, facecolors="none", edgecolors="#111111",
                                   linewidths=1.2, zorder=4)
    axes[-1].set_xlabel("Собственный шаг решения (сквозная нумерация)", labelpad=8)
    handles = [Line2D([0], [0], color=styles[p]["color"], linestyle=styles[p]["linestyle"],
                      marker=styles[p]["marker"], markerfacecolor=styles[p]["markerfacecolor"],
                      markersize=5.2, linewidth=1.45, label=styles[p]["label"]) for p in POLICIES]
    handles.extend([
        Line2D([0], [0], color="#111111", marker="o", markerfacecolor="none",
               linestyle="none", markersize=10, markeredgewidth=1.2, label="Отзыв после окна"),
        Line2D([0], [0], color="#555555", linestyle=(0, (2, 2)), linewidth=1.0,
               label="Граница новой версии"),
        Patch(facecolor="#ededed", edgecolor="#bdbdbd", linewidth=0.5,
              label="Назначение ожидания"),
    ])
    legend = fig.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.51, 0.995),
                        ncol=2, frameon=False, fontsize=FONT_PT, columnspacing=1.0,
                        handlelength=2.2, handletextpad=0.6, labelspacing=0.5)
    footer = fig.text(
        0.51, 0.022,
        "Разрыв линий: новая калибровка (36 окон) и квалификация (18 окон).\n"
        "Фон — назначение ожидания в первой версии; во второй ожидания нет.\n"
        "Вертикальное смещение разделяет совпадающие действия.",
        ha="center", va="bottom", fontsize=10.0, linespacing=1.25,
    )
    fig.subplots_adjust(left=0.135, right=0.98, bottom=0.165, top=0.815, hspace=0.48)
    # Check outer text extents on the future render, keeping the fixed 160 mm width.
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    canvas = fig.bbox
    artists = [legend, footer, *note_artists]
    for ax in axes:
        artists.extend((ax.title, ax.xaxis.label, ax.yaxis.label))
        artists.extend(ax.get_xticklabels())
        artists.extend(ax.get_yticklabels())
    for artist in artists:
        if not artist.get_visible():
            continue
        box = artist.get_window_extent(renderer)
        require(box.x0 >= canvas.x0 - 0.5 and box.y0 >= canvas.y0 - 0.5
                and box.x1 <= canvas.x1 + 0.5 and box.y1 <= canvas.y1 + 0.5,
                "Текст рисунка выходит за границу 160-миллиметрового полотна; экспорт остановлен.")
    OUT.mkdir(parents=True, exist_ok=True)
    paths = []
    for extension in ("png", "svg"):
        path = OUT / f"r07_readmission.{extension}"
        # No tight crop: the exported figure retains its declared physical width.
        fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches=None)
        paths.append(str(path))
    plt.close(fig)
    return paths


def main():
    try:
        histories, metadata = load_complete_histories()
        paths = render(histories)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"Рисунок 13 не построен: {error}") from error
    print(json.dumps({**metadata, "figures": paths, "width_mm": WIDTH_MM,
                      "height_mm": HEIGHT_MM, "font_pt_at_160mm": FONT_PT,
                      "physical_windows_executed_by_this_script": 0},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
