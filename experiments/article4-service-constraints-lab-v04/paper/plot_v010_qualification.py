"""Article 4 v0.10: explicit calibration precondition in Algorithm 2.

Only qualification_flow is generated. The unchanged historical v0.9 source
and figures remain in their original directory. This diagram makes explicit
that qualification cannot begin when the predefined conditions do not allow
a forecast table to be formed. It does not weaken those conditions or invent
a successful forecast, qualification, or subsequent decision.

At the intended 160 mm width, the figure is 236 mm tall with 11 pt text.
All text bounding boxes and diamond clearances are checked before export.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Polygon
from matplotlib.path import Path as PlotPath


ROOT = Path(__file__).resolve().parent
OUT = ROOT / "figures_v010"
WIDTH_MM = 160.0
FONT_PT = 11.0
DPI = 300
INK = "#222222"


@dataclass
class Node:
    name: str
    text: str
    left: float
    top: float
    width: float
    height: float
    shape: str = "process"
    artist: object | None = None

    @property
    def center(self):
        return (self.left + self.width / 2, self.top + self.height / 2)

    @property
    def upper(self):
        return (self.center[0], self.top)

    @property
    def bottom(self):
        return (self.center[0], self.top + self.height)

    @property
    def west(self):
        return (self.left, self.center[1])

    @property
    def east(self):
        return (self.left + self.width, self.center[1])


class Diagram:
    def __init__(self, name, height, main_x=56.0, main_width=88.0):
        assert height <= 236
        self.name = name
        self.height = height
        self.main_x = main_x
        self.main_width = main_width
        self.nodes = {}
        self.edges = []
        self.notes = []

    def add(self, name, text, top, height, *, center=None, width=None,
            shape="process"):
        center = self.main_x if center is None else center
        width = self.main_width if width is None else width
        node = Node(name, text, center - width / 2, top, width, height, shape)
        assert 0 < node.left and node.left + width < WIDTH_MM
        assert 0 < top and top + height < self.height
        self.nodes[name] = node
        return node

    def diamond(self, name, text, top, height, *, center=None, width=82.0):
        return self.add(name, text, top, height, center=center, width=width,
                        shape="decision")

    def side(self, name, text, top, height, *, shape="return"):
        return self.add(name, text, top, height, center=132.0, width=50.0,
                        shape=shape)

    def edge(self, points, label=None, label_xy=None, *, rotate=0):
        points = list(points)
        assert len(points) >= 2
        if label and label_xy is None:
            a, b = points[0], points[1]
            if a[0] == b[0]:
                label_xy = (a[0] + 3.2, (a[1] + b[1]) / 2)
            else:
                label_xy = ((a[0] + b[0]) / 2, a[1] - 2.4)
        self.edges.append((points, label, label_xy, rotate))

    def down(self, a, b, label=None):
        self.edge([self.nodes[a].bottom, self.nodes[b].upper], label)

    def across(self, a, b, label=None):
        self.edge([self.nodes[a].east, self.nodes[b].west], label)

    def note(self, x, y, text, *, rotate=0):
        self.notes.append((x, y, text, rotate))


def qualification():
    d = Diagram("qualification_flow", 236)
    d.add("source", "Правило формирования и область $U$\nРаздельные данные калибровки\nи квалификации", 2, 16, shape="return")
    d.add("calibration", "1. Исполнить калибровку по плану\nПроверить условия формирования $U$", 23, 12)
    d.note(132, 29, "Действия и пределы\nназначены планом\nсерии")
    formed = d.diamond("formed", "Таблица $U$\nсформирована\nпо заданным условиям?", 40, 26, width=90)
    d.side("stop_before_qualification", "Не начинать\nквалификацию\nСохранить причину отказа", formed.center[1] - 10, 20)
    d.add("freeze", "Зафиксировать версию $U$\nдо открытия квалификации", 71, 11)
    d.add("qualification", "2. Исполнить отдельный\nквалификационный набор\nпо фиксированному плану", 87, 14)
    p = d.diamond("complete", "Набор полон;\nисточники\nподтверждены?", 106, 22)
    d.side("reject", "Не фиксировать\nквалификацию\nНовые допуски закрыты", p.center[1] - 9, 18)
    d.add("next", "Для очередного действия $a$:\nвсе окна из $Q(a)$", 133, 11)
    good = d.diamond("good", "Контекст совпал;\nвсе $X_j$ определены\nи $X_j\\leq U_j(a)$\nво всех окнах?", 149, 29, width=96)
    opened = d.add("admit", "Открыть допуск:\n$c_0(a)=1$", 183, 12)
    closed = d.side("closed", "Оставить закрытым:\n$c_0(a)=0$; причина", 183, 12)
    more = d.diamond("more", "Остались\nдействия?", 202, 14)
    d.add("result", "Зафиксировать $c_0$, причины и происхождение\nСвязать с неизменной версией $U$\nДалее — последовательный контроль", 220, 14, shape="return")
    for a, b in [("source", "calibration"), ("calibration", "formed"),
                 ("freeze", "qualification"), ("qualification", "complete"),
                 ("next", "good")]:
        d.down(a, b)
    d.down("formed", "freeze", "да")
    d.across("formed", "stop_before_qualification", "нет")
    d.down("complete", "next", "да")
    d.across("complete", "reject", "нет")
    d.down("good", "admit", "да")
    d.edge([good.east, (closed.center[0], good.center[1]), closed.upper], "нет", (108, good.center[1] - 3))
    d.edge([opened.bottom, (opened.center[0], 198), more.upper])
    d.edge([closed.bottom, (closed.center[0], 198), (opened.center[0], 198)])
    target = d.nodes["next"]
    d.edge([more.west, (3, more.center[1]), (3, target.center[1]), target.west], "да", (9, more.center[1] - 3))
    d.down("more", "result", "нет")
    return d


def draw_node(ax, node):
    if node.shape == "decision":
        patch = Polygon([node.upper, node.east, node.bottom, node.west],
                        facecolor="white", edgecolor=INK, linewidth=.85, zorder=3)
    else:
        style = "round,pad=0,rounding_size=1.3" if node.shape == "return" else "square,pad=0"
        patch = FancyBboxPatch((node.left, node.top), node.width, node.height,
                              boxstyle=style, facecolor="#f5f5f5" if node.shape == "return" else "#fafafa",
                              edgecolor=INK, linewidth=.85, zorder=3)
    ax.add_patch(patch)
    node.artist = ax.text(*node.center, node.text, fontsize=FONT_PT,
                          color="#111111", ha="center", va="center",
                          linespacing=1.08, zorder=4)


def verify_text(fig, ax, diagram):
    """Use actual font extents, rather than a character-count estimate."""
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    for node in diagram.nodes.values():
        box = node.artist.get_window_extent(renderer=renderer).transformed(ax.transData.inverted())
        x0, x1 = sorted([box.x0, box.x1])
        y0, y1 = sorted([box.y0, box.y1])
        if not (x0 >= node.left + .3 and x1 <= node.left + node.width - .3
                and y0 >= node.top + .3 and y1 <= node.top + node.height - .3):
            raise RuntimeError(f"{diagram.name}/{node.name}: text outside node: {box.bounds}")
        if node.shape == "decision":
            # The text box is centred in a rhombus. Its farthest corner must
            # remain within the polygon, with a small typographic clearance.
            envelope = ((x1 - x0 + .6) / node.width + (y1 - y0 + .6) / node.height)
            if envelope > 1:
                raise RuntimeError(f"{diagram.name}/{node.name}: text touches diamond ({envelope:.3f})")


def render(diagram):
    fig = plt.figure(figsize=(WIDTH_MM / 25.4, diagram.height / 25.4))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, WIDTH_MM)
    ax.set_ylim(diagram.height, 0)
    ax.set_axis_off()
    for points, label, label_xy, rotate in diagram.edges:
        path = PlotPath(points, [PlotPath.MOVETO] + [PlotPath.LINETO] * (len(points) - 1))
        ax.add_patch(FancyArrowPatch(path=path, arrowstyle="-|>", mutation_scale=8,
                                    linewidth=.8, color=INK, zorder=1))
        if label:
            ax.text(*label_xy, label, fontsize=FONT_PT, ha="center", va="center",
                    color="#111111", rotation=rotate, zorder=5)
    for node in diagram.nodes.values():
        draw_node(ax, node)
    for x, y, text, rotate in diagram.notes:
        ax.text(x, y, text, fontsize=FONT_PT, ha="center", va="center",
                linespacing=1.08, rotation=rotate, color="#333333", zorder=4)
    verify_text(fig, ax, diagram)
    OUT.mkdir(exist_ok=True)
    for extension in ("png", "svg"):
        fig.savefig(OUT / f"{diagram.name}.{extension}", dpi=DPI, facecolor="white")
    plt.close(fig)
    return {"name": diagram.name, "width_mm": WIDTH_MM,
            "height_mm": diagram.height, "font_pt_at_160mm": FONT_PT,
            "nodes": len(diagram.nodes)}


def main():
    plt.rcParams.update({"font.family": "Liberation Serif", "font.size": FONT_PT,
                         "mathtext.fontset": "stix", "svg.fonttype": "none",
                         "svg.hashsalt": "article4-v010-qualification"})
    result = render(qualification())
    print(json.dumps({"figures": [result], "output": str(OUT)}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
