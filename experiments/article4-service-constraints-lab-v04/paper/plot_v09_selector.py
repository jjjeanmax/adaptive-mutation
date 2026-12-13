"""Exact nine-step flowchart for article 4 Algorithm 1.

Source of the control flow:
  article4_v0.8.md, Algorithm 1 (steps 1--9), and
  lab04_execution/r02/selector.py, select_action, numeric_checks=True.

The baseline status is diagnostic.  Its known violation is not an admission
gate.  A missing basis takes precedence over a missing baseline forecast.
Only the existing article algorithm is illustrated; no experiment is run.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Polygon


ROOT = Path(__file__).resolve().parent
OUT = ROOT / "figures_v09"
MM_PER_INCH = 25.4
PAGE_WIDTH_MM = 170.0
PAGE_HEIGHT_MM = 220.0
FONT_PT = 12.0


@dataclass
class Node:
    name: str
    step: int | None
    shape: str
    text: str
    left: float
    top: float
    width: float
    height: float
    artist: object | None = None

    @property
    def center(self):
        return (self.left + self.width / 2, self.top + self.height / 2)

    @property
    def bottom(self):
        return (self.center[0], self.top + self.height)

    @property
    def upper(self):
        return (self.center[0], self.top)

    @property
    def right(self):
        return (self.left + self.width, self.center[1])

    @property
    def west(self):
        return (self.left, self.center[1])


def draw_node(ax, node):
    if node.shape == "decision":
        cx, cy = node.center
        patch = Polygon([node.upper, node.right, node.bottom, node.west], closed=True,
                        facecolor="white", edgecolor="#222222", linewidth=0.9, zorder=3)
    else:
        style = "round,pad=0,rounding_size=1.4" if node.shape == "return" else "square,pad=0"
        patch = FancyBboxPatch((node.left, node.top), node.width, node.height,
                              boxstyle=style, facecolor="#f4f4f4" if node.shape == "return" else "#f8f8f8",
                              edgecolor="#222222", linewidth=0.9, zorder=3)
    ax.add_patch(patch)
    node.artist = ax.text(*node.center, node.text, fontsize=FONT_PT, ha="center", va="center",
                          color="#111111", linespacing=1.08, zorder=4)


def arrow(ax, start, end, label=None, *, horizontal=False):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=8.5,
                                linewidth=0.85, color="#222222", shrinkA=0.7,
                                shrinkB=0.7, zorder=2))
    if label:
        if horizontal:
            xy = ((start[0] + end[0]) / 2, start[1] - 1.7)
            ax.text(*xy, label, fontsize=FONT_PT, ha="center", va="bottom", zorder=5)
        else:
            xy = (start[0] + 3.2, (start[1] + end[1]) / 2)
            ax.text(*xy, label, fontsize=FONT_PT, ha="left", va="center", zorder=5)


def make_nodes():
    # Each numbered operation maps directly to the corresponding table row.
    # The unnumbered diamonds are the two gates within steps 5 and 6.
    specifications = [
        ("input", 1, "decision", "1. Обязательный\nвход корректен?", 17.0),
        ("baseline_status", 2, "process",
         "2. Установить статус $z_0$\n"
         "$V(a_0)=0$: «неизвестен».\n"
         "При $V(a_0)=1$ сравнить $U(a_0)$ с $b$:\n"
         "все пределы соблюдены: «в пределах»;\n"
         "иначе: «известное превышение».", 27.0),
        ("basis", 3, "decision", "3. Основание $R=1$?", 14.0),
        ("baseline_current", 4, "decision", "4. $V(a_0)=1$?", 14.0),
        ("feasible", 5, "process",
         "5. Построить $F$:\n$V(a)=1$ и все $U_j(a)\\leq b_j$", 12.0),
        ("feasible_nonempty", None, "decision", "$F\\ne\\varnothing$?", 11.0),
        ("coverage", 6, "process",
         "6. Вычислить $G(a)$ на $F$;\nсформировать $F^+$ при $G(a)>0$", 13.0),
        ("positive_nonempty", None, "decision", "$F^+\\ne\\varnothing$?", 11.0),
        ("cost", 7, "process",
         "7. Вычислить $C(a)$ по (5)\nдля каждого $a\\in F^+$", 12.0),
        ("pareto", 8, "process",
         "8. Парето-отбор по $G$ и всем $U_j$:\n"
         "удалить доминируемые действия;\nполучить $F_{\\mathrm{nd}}$", 16.0),
        ("lexicographic", 9, "process",
         "9. Лексикографический выбор на $F_{\\mathrm{nd}}$:\n"
         "$\\max G$ → $\\min C$ → порядок $r$", 13.0),
        ("active_return", None, "return",
         "Вернуть $a^*$, $z_0$ и причину\n"
         "«активное действие выбрано»;\n$G(a^*)$, $C(a^*)$, $U(a^*)$", 18.0),
    ]
    gaps = [4.5, 3.0, 5.0, 4.5, 3.0, 4.5, 3.0, 4.5, 2.5, 2.5, 2.5]
    main, top = [], 1.5
    for index, (name, step, shape, text, height) in enumerate(specifications):
        width = 84.0 if shape == "decision" else 96.0
        main.append(Node(name, step, shape, text, 52.0 - width / 2, top, width, height))
        top += height + (gaps[index] if index < len(gaps) else 0)
    by_name = {node.name: node for node in main}
    returns = []
    rejection_messages = [
        ("input", "invalid_input", "Вернуть $a_0$\n«некорректный вход»;\n$z_0$: «неизвестен»"),
        ("basis", "no_basis", "Вернуть $a_0$, $z_0$\n«нет основания\nвмешательства»"),
        ("baseline_current", "baseline_missing",
         "Вернуть $a_0$, $z_0$\n«нет актуального\nбазового прогноза»"),
        ("feasible_nonempty", "no_feasible",
         "Вернуть $a_0$, $z_0$\n«нет допустимого\nактивного действия»"),
        ("positive_nonempty", "no_positive_coverage",
         "Вернуть $a_0$, $z_0$\n«нет положительного\nпокрытия»"),
    ]
    for parent, name, text in rejection_messages:
        returns.append((parent, Node(name, None, "return", text, 110.0,
                                     by_name[parent].center[1] - 8.25, 58.0, 16.5)))
    assert [node.step for node in main if node.step is not None] == list(range(1, 10))
    assert by_name["basis"].top < by_name["baseline_current"].top
    assert top < PAGE_HEIGHT_MM
    return main, returns


def check_text_bounds(fig, ax, nodes):
    """Reject actual text spilling beyond a node before saving an artifact."""
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    for node in nodes:
        box = node.artist.get_window_extent(renderer=renderer).transformed(ax.transData.inverted())
        x0, x1 = sorted([box.x0, box.x1])
        y0, y1 = sorted([box.y0, box.y1])
        if not (x0 >= node.left + .3 and x1 <= node.left + node.width - .3
                and y0 >= node.top + .3 and y1 <= node.top + node.height - .3):
            raise RuntimeError(f"Text exceeds the rectangular bounds of {node.name}: {box.bounds}")
        print(f"{node.name}: text {x1-x0:.1f}×{y1-y0:.1f} mm, node {node.width:g}×{node.height:g} mm")


def main():
    plt.rcParams.update({
        "font.family": "Liberation Serif", "font.size": FONT_PT,
        "mathtext.fontset": "stix", "svg.fonttype": "none",
    })
    fig = plt.figure(figsize=(PAGE_WIDTH_MM / MM_PER_INCH, PAGE_HEIGHT_MM / MM_PER_INCH))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, PAGE_WIDTH_MM)
    ax.set_ylim(PAGE_HEIGHT_MM, 0)
    ax.set_axis_off()
    main_nodes, returns = make_nodes()
    by_name = {node.name: node for node in main_nodes}
    for node in main_nodes:
        draw_node(ax, node)
    for _, node in returns:
        draw_node(ax, node)
    for previous, following in zip(main_nodes, main_nodes[1:]):
        arrow(ax, previous.bottom, following.upper,
              "да" if previous.shape == "decision" else None)
    for parent, node in returns:
        arrow(ax, by_name[parent].right, node.west, "нет", horizontal=True)
    ax.text(139, by_name["baseline_status"].center[1],
            "$z_0$ передаётся\nво все результаты.\n"
            "Известное превышение\nне останавливает выбор.",
            ha="center", va="center", fontsize=FONT_PT, linespacing=1.10,
            color="#333333", zorder=4)
    check_text_bounds(fig, ax, main_nodes + [node for _, node in returns])
    OUT.mkdir(exist_ok=True)
    for extension in ("png", "svg"):
        fig.savefig(OUT / f"selection_flow.{extension}", dpi=300, facecolor="white")
    plt.close(fig)
    print("Saved exact-size 170×220 mm, 12 pt selector flowchart:", OUT)


if __name__ == "__main__":
    main()
