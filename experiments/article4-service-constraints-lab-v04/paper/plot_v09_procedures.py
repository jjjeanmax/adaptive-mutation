"""Exact procedure flowcharts for article 4, version 0.9.

Every drawing is 160 mm wide, with actual 11.5 pt text at its intended Word
insertion width. No diagram exceeds 220 mm in height. Six separate figures
replace the former five Graphviz drawings: qualification and sequential
monitoring are separate figures, so neither needs an unreadable reduction.

The source is the article's Algorithms 1--2, the documented experimental
procedure, and the r03 qualification/controller implementation. This script
illustrates existing control flow; it does not run or modify an experiment.
The already accepted selection_flow drawing is deliberately not regenerated.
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
OUT = ROOT / "figures_v09"
WIDTH_MM = 160.0
FONT_PT = 11.5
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
        assert height <= 220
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


def control():
    d = Diagram("control_flow", 215, main_x=52, main_width=94)
    d.add("source", "Те же входы, что у алгоритма 1", 2, 12, shape="return")
    d.add("initial", "Шаги 1–4 алгоритма 1:\nпроверка входа, статус $z_0$,\nоснование $R$, актуальность $a_0$", 20, 17)
    p = d.diamond("passed", "Проверки\nпройдены?", 43, 18, width=84)
    d.add("candidates", "Построить $F$: актуальные\nактивные действия\nНе сравнивать $U$ с пределами $b$", 67, 18)
    q = d.diamond("any", "$F\\ne\\varnothing$?", 91, 13, width=84)
    d.add("coverage", "Вычислить $G$ на $F$;\nоставить действия с $G>0$", 110, 13)
    g = d.diamond("positive", "Есть положительное\nпокрытие?", 129, 17, width=84)
    d.add("ranking", "Вычислить $C$\nПарето-отбор по $G$ и всем $U_j$\nВыбор: $\\max G$ → $\\min C$ → порядок $r$", 152, 21)
    d.add("diagnostic", "Есть $j$: $U_j(a^*)>b_j$ — отметить\nДиагностика не отменяет выбор", 179, 14)
    d.add("result", "Действие $a^*$, причина, статус $z_0$\n$G$, $C$ и использованный $U(a^*)$", 199, 13, shape="return")
    d.side("initial_return", "Сохранить $a_0$\nИсходная причина\nи статус $z_0$", p.center[1] - 9, 18)
    d.side("empty_return", "Сохранить $a_0$, $z_0$\nНет допустимого\nактивного действия", q.center[1] - 9, 18)
    d.side("coverage_return", "Сохранить $a_0$, $z_0$\nНет положительного\nпокрытия", g.center[1] - 9, 18)
    chain = ["source", "initial", "passed", "candidates", "any", "coverage", "positive", "ranking", "diagnostic", "result"]
    for a, b in zip(chain, chain[1:]):
        d.down(a, b, "да" if d.nodes[a].shape == "decision" else None)
    for a, b in [("passed", "initial_return"), ("any", "empty_return"), ("positive", "coverage_return")]:
        d.across(a, b, "нет")
    return d


def calibration():
    d = Diagram("calibration_flow", 208)
    d.add("source", "Завершённая калибровка\nПлан, исходники и правило\nфиксированных надбавок", 2, 15, shape="return")
    d.add("recompute", "Независимо пересчитать\nкалибровочные измерения", 23, 13)
    p = d.diamond("valid", "Все $X$ определены;\nусловия и архив\nподтверждены?", 42, 27)
    d.side("reject", "Не фиксировать $U$\nСохранить причину\nотказа", p.center[1] - 9, 18)
    d.add("next", "Очередная пара\n«контекст, действие»", 75, 12)
    d.add("maxima", "Найти покомпонентные\nмаксимумы $m_1,m_2,m_3,m_4$", 93, 13)
    d.add("margins", "Заданные надбавки:\n$U_1=m_1+1$; $U_2=1{,}25m_2+2$\n$U_3=\\min(100,m_3+5)$\n$U_4=1{,}25m_4+0{,}01$; для $a_0$: $0$", 112, 27)
    more = d.diamond("more", "Остались\nгруппы?", 145, 15)
    d.add("freeze", "Повторно проверить происхождение\nЗафиксировать $U$, время\nи контрольные суммы", 166, 18)
    d.add("result", "Неизменная таблица $U$\nСледующая стадия использует\nотдельные новые данные", 190, 15, shape="return")
    for a, b in [("source", "recompute"), ("recompute", "valid"), ("next", "maxima"), ("maxima", "margins"), ("margins", "more"), ("freeze", "result")]:
        d.down(a, b)
    d.down("valid", "next", "да")
    d.across("valid", "reject", "нет")
    d.down("more", "freeze", "нет")
    target = d.nodes["next"]
    d.edge([more.west, (3, more.center[1]), (3, target.center[1]), target.west], "да", (9, more.center[1] - 3))
    return d


def qualification():
    d = Diagram("qualification_flow", 212)
    d.add("source", "Правило формирования и область $U$\nРаздельные данные калибровки\nи квалификации", 2, 17, shape="return")
    d.add("calibration", "1. Новая калибровка по плану\nЗафиксировать версию $U$\nдо открытия квалификации", 25, 17)
    d.note(132, 33, "Действия назначены\nзаранее; расширенные\nпределы обслуживания")
    d.add("qualification", "2. Исполнить отдельный\nквалификационный набор\nпо фиксированному плану", 48, 17)
    p = d.diamond("complete", "Набор полон;\nисточники\nподтверждены?", 71, 23)
    d.side("reject", "Не фиксировать\nквалификацию\nНовые допуски закрыты", p.center[1] - 9, 18)
    d.add("next", "Для очередного действия $a$:\nвсе окна из $Q(a)$", 100, 11)
    good = d.diamond("good", "Контекст совпал;\nвсе $X_j$ определены\nи $X_j\\leq U_j(a)$\nво всех окнах?", 117, 29, width=96)
    opened = d.add("admit", "Открыть допуск:\n$c_0(a)=1$", 152, 13)
    closed = d.side("closed", "Оставить закрытым:\n$c_0(a)=0$; причина", 152, 13)
    more = d.diamond("more", "Остались\nдействия?", 174, 14)
    d.add("result", "Зафиксировать $c_0$, причины и происхождение\nСвязать с неизменной версией $U$\nДалее — последовательный контроль", 193, 17, shape="return")
    for a, b in [("source", "calibration"), ("calibration", "qualification"), ("qualification", "complete"), ("next", "good")]:
        d.down(a, b)
    d.down("complete", "next", "да")
    d.across("complete", "reject", "нет")
    d.down("good", "admit", "да")
    d.edge([good.east, (closed.center[0], good.center[1]), closed.upper], "нет", (108, good.center[1] - 3))
    d.edge([opened.bottom, (opened.center[0], 168), more.upper])
    d.edge([closed.bottom, (closed.center[0], 168), (opened.center[0], 168)])
    target = d.nodes["next"]
    d.edge([more.west, (3, more.center[1]), (3, target.center[1]), target.west], "да", (9, more.center[1] - 3))
    d.down("more", "result", "нет")
    return d


def monitor():
    d = Diagram("monitor_flow", 220)
    d.add("source", "Зафиксированные $U$ и область применения\nТекущий исторический допуск $c_t(a)$", 2, 14, center=80, width=148, shape="return")
    record = d.add("context", "3. Перед решением проверить\nи сохранить признак контекста $\\chi_t$", 22, 13)
    check = d.diamond("match", "$\\chi_t=1$?", 41, 15)
    actual = d.add("effective", "Эффективный допуск:\n$V_t(a)=c_t(a)$", 62, 12)
    mismatch = d.side("mismatch", "Все $V_t(a)=0$,\nвключая $a_0$;\n$c_t$ не изменять", 60, 18)
    d.add("select", "Алгоритм 1:\nвыбрать $a_t$ с маской $V_t$", 88, 12)
    d.add("execute", "4. Исполнить действие; завершить окно\nВычислить $X$, сохраняя неопределённость\nИспользовать сохранённый $\\chi_t$", 106, 19)
    comparable = d.diamond("comparable", "$\\chi_t=1$?", 131, 13)
    unavailable = d.side("unavailable", "Контекст несопоставим:\nисторический допуск\nсохранить", 128.5, 18)
    good = d.diamond("good", "Все $X_j$ определены\nи $X_j\\leq U_j(a_t)$\nдля всех $j$?", 150, 24, width=96)
    keep = d.add("keep", "5. $c_{t+1}=c_t$\nЗакрытый допуск\nне открывать", 180, 16)
    revoke = d.side("revoke", "5. Закрыть только\n$c_{t+1}(a_t)=0$\nОстальные не менять", 180, 16)
    result = d.add("result", "Записать $c_t,V_t,c_{t+1}$,\nконтекст, исход и причину", 204, 12, shape="return")
    d.edge([d.nodes["source"].bottom, (80, 19), (record.center[0], 19), record.upper])
    d.down("context", "match")
    d.down("match", "effective", "да")
    d.edge([check.east, (mismatch.center[0], check.center[1]), mismatch.upper], "нет", (106, check.center[1] - 3))
    d.edge([actual.bottom, (actual.center[0], 82), d.nodes["select"].upper])
    d.edge([mismatch.bottom, (mismatch.center[0], 82), (actual.center[0], 82)])
    d.down("select", "execute")
    d.down("execute", "comparable")
    d.down("comparable", "good", "да")
    d.across("comparable", "unavailable", "нет")
    d.down("good", "keep", "да")
    d.edge([good.east, (revoke.center[0], good.center[1]), revoke.upper], "нет", (112, good.center[1] - 3))
    d.edge([keep.bottom, (keep.center[0], 200), result.upper])
    d.edge([revoke.bottom, (revoke.center[0], 200), (keep.center[0], 200)])
    # A non-comparable context bypasses the empirical revocation branch.
    d.edge([unavailable.east, (159, unavailable.center[1]), (159, 200), (keep.center[0], 200)])
    # Good windows never reopen a closed historical bit. A new admission is
    # a separate calibration/qualification cycle, not an edge in this loop.
    d.edge([result.bottom, (result.center[0], 218), (3, 218), (3, record.center[1]), record.west])
    d.note(6.5, 116, "следующее собственное окно", rotate=90)
    return d


def episode():
    d = Diagram("episode_flow", 219, main_x=80, main_width=148)
    d.add("source", "Условие фиксированного расписания; план\nи зафиксированная таблица $U$", 2, 12, shape="return")
    d.add("reset", "Сбросить службу и кэш\nПолучить исходную конфигурацию", 20, 12)
    d.add("prefix", "40 операций префикса: дождаться всех исходов; закрыть префикс\nПо исходам вычислить расход $e$ и остаток бюджета $B$", 38, 13)
    d.add("decision", "Записать начало и конец выбора\nПолный вариант / контроль / заданное действие", 57, 12)
    fork = d.add("fork", "Запустить параллельное исполнение", 75, 8)
    clients = d.add("clients", "160 штатных операций\nПервая: конец выбора + 5 мс\nСрок каждого запроса\nсохраняется в журнале", 93, 24, center=35, width=60)
    command = d.add("command", "Запустить команду\nмутации или $a_0$", 93, 13, center=116, width=74)
    active = d.diamond("active", "$a^*\\ne a_0$?", 112, 14, center=116, width=68)
    ready = d.add("readiness", "Проверять готовность\nдо успеха или срока", 132, 13, center=116, width=74)
    extra = d.add("extra", "Дождаться команды и проверки\n(если она выполнялась)\nДополнительный клиент:\nстарые → обновление → новые", 156, 23, center=116, width=74)
    d.note(35, 148, "Штатная нагрузка\nне ждёт переключения\nи проверки готовности")
    join = d.add("join", "Дождаться всех задач и конца окна\nПолучить журнал службы и отсчёты CPU", 187, 12)
    d.add("archive", "Сохранить обращения, сроки и события; вычислить $e$, $X$, превышения\nПолный архив включает ошибки и неопределённые показатели", 205, 12, shape="return")
    for a, b in [("source", "reset"), ("reset", "prefix"), ("prefix", "decision"), ("decision", "fork"), ("command", "active"), ("join", "archive")]:
        d.down(a, b)
    d.edge([fork.bottom, (80, 88), (clients.center[0], 88), clients.upper])
    d.edge([(80, 88), (command.center[0], 88), command.upper])
    d.down("active", "readiness", "да")
    d.edge([active.east, (158, active.center[1]), (158, 150), (116, 150)], "нет", (154, active.center[1] - 3))
    d.edge([ready.bottom, (116, 150), extra.upper])
    d.edge([clients.bottom, (clients.center[0], 125), (8, 125), (8, 183), (80, 183), join.upper])
    d.edge([extra.bottom, (extra.center[0], 183), (80, 183)])
    return d


def analysis():
    d = Diagram("analysis_flow", 219)
    d.add("source", "Первичные журналы, расписание, план\nИсходники и зафиксированные\nпрогнозы", 2, 14, shape="return")
    p = d.diamond("valid", "Набор полон,\nпроисхождение\nподтверждено?", 22, 23)
    d.side("reject", "Не принимать сводку\nСохранить ошибку\nпроверки", p.center[1] - 9, 18)
    target = d.add("next", "Очередной эпизод:\nвосстановить исходы операций\nпо срокам, ответам и журналу", 51, 16)
    d.add("metrics", "Пересчитать $e$ и $X$:\nошибки, p95, CPU, готовность", 73, 12)
    d.add("decision", "Независимо проверить выбор,\nсостояния и границы времени\nначала и конца решения", 91, 16)
    q = d.diamond("consistent", "Запись\nсогласована?", 113, 17)
    mark = d.side("mark", "Отметить расхождение\nЗапись не удалять\nСводку не принимать", q.center[1] - 9, 18)
    more = d.diamond("more", "Остались\nэпизоды?", 141, 15)
    d.add("summary", "Раздельно: $X_j>b_j$ и $X_j>U_j$\nИсходное нарушение бюджета\nи новые ошибки после решения", 162, 18)
    d.add("check", "Проверить знаменатели и подвыборки\nСнова сверить неизменность источников", 186, 12)
    d.add("result", "Отчёт проверки; при успехе — сводка\nСтатус и контрольные суммы", 204, 13, shape="return")
    d.down("source", "valid")
    d.down("valid", "next", "да")
    d.across("valid", "reject", "нет")
    for a, b in [("next", "metrics"), ("metrics", "decision"), ("decision", "consistent"), ("summary", "check"), ("check", "result")]:
        d.down(a, b)
    d.edge([q.bottom, (q.center[0], 137), more.upper], "да", (q.center[0] + 3.2, 133))
    d.across("consistent", "mark", "нет")
    d.edge([mark.bottom, (mark.center[0], 137), (q.center[0], 137)])
    d.edge([more.west, (3, more.center[1]), (3, target.center[1]), target.west], "да", (9, more.center[1] - 3))
    d.down("more", "summary", "нет")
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
                         "mathtext.fontset": "stix", "svg.fonttype": "none"})
    figures = [qualification(), monitor(), control(), calibration(), episode(), analysis()]
    results = [render(diagram) for diagram in figures]
    print(json.dumps({"figures": results, "output": str(OUT)}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
