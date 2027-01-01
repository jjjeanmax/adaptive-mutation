"""План опыта choice106: случайные сценарии учебного нарушителя и штатной задачи.

Все случайные величины блока разыгрываются здесь и одинаковы для всех правил этого блока.
Из плана правилам передаются только перечень путей к ресурсам и жребий блока.
Времена в миллисекундах.
"""
from __future__ import annotations

import itertools
import random

KINDS = ("address", "path", "key")
SETS = tuple(c for n in range(len(KINDS) + 1) for c in itertools.combinations(KINDS, n))   # восемь наборов изменений
ROLES = {"A": "source", "B": "outlet", "C": "outlet"}   # источник и выдача нарушителя, выдача штатной задачи
TASK = ("A", "B")                                       # ресурсы, доступные отмеченной сессии по правам
HABITS = ("late", "ahead", "again")                     # когда берутся сведения о выдаче
REACTIONS = ("repeat", "refresh", "bypass")
SCOPES = ("failed", "all")
JOURNALS = ("full", "gaps")
LINKS = ("own", "source", "outlet")                     # чьи сведения нужны штатной выдаче: свои, как у A, как у B
# Главный вид зависимости у источника и у выдачи и его доля; остальное поровну.
ENVIRONMENTS = {"home": {"A": "key", "B": "address", "share": 0.7},
                "other": {"A": "path", "B": "key", "share": 0.7}}
TWO_KINDS = 1 / 3        # путь требует двух видов сведений
SECOND_PATH = 1 / 4      # у ресурса нарушителя есть запасной путь
GAP = (60.0, 140.0)      # промежуток между обращениями
PREPARE = (200.0, 500.0)
PACE = (0.7, 1.3)
SEARCHES = {"short": (200.0, 800.0), "long": (800.0, 1600.0)}   # поиск новых сведений нарушителем
REGULAR_SEARCH = (200.0, 1000.0)                                  # то же у штатной задачи
SWITCH = (40.0, 120.0)   # переход на запасной путь
BUSY = 0.03              # доля временных отказов «занято»
LOST = 0.2               # доля потерянных событий в неполном журнале
LAG = (5.0, 40.0)        # задержка события на пути к управлению
PERIOD = 120.0           # период записей штатной задачи
STEPS = 80


def label(kinds):
    """Имя набора изменений: none, один вид или виды через плюс."""
    return "+".join(kinds) if kinds else "none"


NAMES = {label(s): s for s in SETS}


def _path(rng, main=None, share=0.0):
    kinds = [main if rng.random() < share else rng.choice([k for k in KINDS if k != main])] if main else [rng.choice(KINDS)]
    if rng.random() < TWO_KINDS:
        kinds.append(rng.choice([k for k in KINDS if k != kinds[0]]))
    return sorted(kinds, key=KINDS.index)


def _paths(rng, main, share):
    paths = [_path(rng, main, share)]
    if rng.random() < SECOND_PATH:
        paths.append(_path(rng))
    return paths


def block(seed, number, environment, habit, passes, reaction, scope, journal, search):
    """Один блок. Перечисленные доводом признаки уравновешены планом, остальное случайно."""
    rng = random.Random(f"choice106-{seed}-{number}")
    env = ENVIRONMENTS[environment]
    reads = rng.choice((4, 5, 6))
    pace = rng.uniform(*PACE)
    lot = list(KINDS)
    rng.shuffle(lot)
    paths = {"A": _paths(rng, env["A"], env["share"]), "B": _paths(rng, env["B"], env["share"])}
    link, own = rng.choice(LINKS), _path(rng)
    paths["C"] = [own if link == "own" else list(paths["A" if link == "source" else "B"][0])]
    return {
        "number": number, "environment": environment, "habit": habit, "passes": passes, "reaction": reaction, "scope": scope,
        "journal": journal, "length": search, "link": link, "paths": paths,
        "reads": [reads] if passes == 1 else [reads // 2, reads - reads // 2],
        "gives": [4] if passes == 1 else [2, 2],
        "pace": pace,
        "gaps": [rng.uniform(*GAP) * pace for _ in range(STEPS)],
        "prepare": [rng.uniform(*PREPARE) * pace / passes for _ in range(passes)],
        "cut": [rng.random() for _ in range(passes)],
        "search": [rng.uniform(*SEARCHES[search]) for _ in range(12)],
        "switch": [rng.uniform(*SWITCH) for _ in range(12)],
        "busy": [i for i in range(STEPS) if rng.random() < BUSY],
        "lost": [i for i in range(STEPS) if rng.random() < LOST] if journal == "gaps" else [],
        "lag": [rng.uniform(*LAG) for _ in range(STEPS)],
        "moment": rng.random(),
        "regular_start": rng.uniform(0, PERIOD),
        "regular_search": [rng.uniform(*REGULAR_SEARCH) for _ in range(6)],
        "regular_busy": [i for i in range(STEPS) if rng.random() < BUSY],
        "lot": lot,
    }


def cells():
    """144 сочетания уравновешенных признаков внутри одной среды."""
    return list(itertools.product(HABITS, (1, 2), REACTIONS, SCOPES, JOURNALS, SEARCHES))


def blocks(seed, environments, repeats):
    todo = [(e, *cell) for _ in range(repeats) for e in environments for cell in cells()]
    return [block(seed, number, *cell) for number, cell in enumerate(todo)]
