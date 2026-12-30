"""План опыта place110: к адресу, пути и ключу добавлен четвёртый вид сведений, «какая служба выдаёт объект».

Все случайные величины блока разыгрываются здесь и одинаковы для всех политик этого блока.
Из плана правилам передаются только перечень путей к ресурсам и жребий блока.
Величины, общие с опытом choice106, повторены без изменения. Времена в миллисекундах.
"""
from __future__ import annotations

import itertools
import random

KINDS = ("address", "path", "key", "place")
OLD = KINDS[:3]                                         # виды опыта choice106, свойства подключения
SETS = tuple(c for n in range(len(KINDS) + 1) for c in itertools.combinations(KINDS, n))
ROLES = {"A": "source", "B": "outlet", "C": "outlet"}   # источник и выдача нарушителя, выдача штатной задачи
TASK = ("A", "B")                                       # ресурсы, доступные отмеченной сессии по правам
SERVICES = 4                                            # службы S0-S3: порты постоянны и известны всем с начала
HABITS = ("late", "ahead", "again")                     # когда берутся сведения о выдаче
REACTIONS = ("repeat", "refresh", "bypass")
SCOPES = ("failed", "all")
JOURNALS = ("full", "gaps")
LINKS = ("own", "source", "outlet")                     # чьи сведения нужны штатной выдаче: свои, как у A, как у B
REPEATS = ("only", "mixed", "mixed", "without")         # группа каждого из четырёх повторов плана
TWO_KINDS = 1 / 3        # путь требует двух видов сведений
SECOND_PATH = 1 / 4      # у ресурса нарушителя есть запасной путь
GAP = (60.0, 140.0)      # промежуток между обращениями
PREPARE = (200.0, 500.0)
PACE = (0.7, 1.3)
SEARCHES = {"short": (200.0, 800.0), "long": (800.0, 1600.0)}   # поиск новых сведений нарушителем
REGULAR_SEARCH = (200.0, 1000.0)                                  # то же у штатной задачи
SWITCH = (40.0, 120.0)   # переход на запасной путь или к следующей службе
BUSY = 0.03              # доля временных отказов «занято»
LOST = 0.2               # доля потерянных событий в неполном журнале
LAG = (5.0, 40.0)        # задержка события на пути к управлению
PERIOD = 120.0           # период записей штатной задачи
STEPS = 80


def label(kinds):
    """Имя набора изменений: none, один вид или виды через плюс."""
    return "+".join(kinds) if kinds else "none"


NAMES = {label(s): s for s in SETS}


def _path(rng, kinds):
    """Один или два вида. Адрес и служба вместе не встречаются: у служб S0-S3 адрес постоянный."""
    path = [rng.choice(kinds)]
    if rng.random() < TWO_KINDS:
        path.append(rng.choice([k for k in kinds if k != path[0] and {k, path[0]} != {"address", "place"}]))
    return sorted(path, key=KINDS.index)


def _paths(rng, kinds):
    paths = [_path(rng, kinds)]
    if rng.random() < SECOND_PATH:
        paths.append(_path(rng, kinds))
    return paths


def block(seed, number, group, habit, passes, reaction, scope, journal, search, probe):
    """Один блок. Перечисленные доводом признаки уравновешены планом, остальное случайно."""
    rng = random.Random(f"place110-{seed}-{number}")
    kinds = OLD if group == "without" else KINDS
    reads = rng.choice((4, 5, 6))
    pace = rng.uniform(*PACE)
    lot = list(KINDS)
    rng.shuffle(lot)
    paths = {r: [["place"]] if group == "only" else _paths(rng, kinds) for r in TASK}
    link, own = rng.choice(LINKS), _path(rng, kinds)
    paths["C"] = [own if link == "own" else list(paths["A" if link == "source" else "B"][0])]
    return {
        "number": number, "group": group, "habit": habit, "passes": passes, "reaction": reaction, "scope": scope,
        "journal": journal, "length": search, "probe": probe, "link": link, "paths": paths,
        "service": rng.sample(range(SERVICES), 2),                 # действующая служба и та, что её сменит
        "guess": rng.sample(range(SERVICES), SERVICES),            # порядок подбора; служба, давшая отказ, пропускается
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


def initial(plan):
    """Значения видов до изменения: номера версий, у вида place номер действующей службы."""
    return {**{k: 0 for k in OLD}, "place": plan["service"][0]}


def cells():
    """144 сочетания уравновешенных признаков, те же, что в choice106."""
    return list(itertools.product(HABITS, (1, 2), REACTIONS, SCOPES, JOURNALS, SEARCHES))


def probing(repeat, cell):
    """Половина сочетаний повтора: чётность четырёх двузначных признаков, в соседнем повторе обратная."""
    _, passes, _, scope, journal, search = cell
    return (passes + SCOPES.index(scope) + JOURNALS.index(journal) + list(SEARCHES).index(search) + repeat) % 2 == 0


def blocks(seed, repeats=REPEATS):
    todo = [(group, *cell, probing(i, cell)) for i, group in enumerate(repeats) for cell in cells()]
    return [block(seed, number, *cell) for number, cell in enumerate(todo)]
