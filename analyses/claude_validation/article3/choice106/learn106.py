"""Обучаемые соперники: таблица «фаза -> действие» и усреднённые деревья по тем же событиям.

Обучение идёт на отдельных блоках, где исполнены все одиночные изменения. Деревья оценивают для каждого вида
долю достигнутых целей по признакам этого вида; берётся вид с наименьшей оценкой.
Вариант с фазой отличается только тем, что ему дополнительно показана фаза.
"""
from __future__ import annotations

import random

from plan106 import KINDS, ROLES, TASK
from rules106 import PHASES, hits, last_event, last_use, phase, unused

TREES, DEPTH, LEAF = 60, 5, 9
FEATURES = ("hits_last", "hits_last_used", "hits_unused", "hits_used", "count", "package_read", "last_is_acquire",
            "last_used_outlet", "resources", "source_known", "outlet_known",
            "hits_source", "hits_outlet", "main_source", "main_outlet", "is_address", "is_path", "is_key")
PHASE_FEATURES = tuple("phase_" + q for q in PHASES)


def features(kind, state, config, with_phase):
    touched = {r for r, v in state.items() if v["fresh"] and hits(kind, r, config)}
    last, used = last_event(state) if state else None, last_use(state)
    row = [int(last in touched), int(used in touched), int(any(unused(state[r]) for r in touched)),
           int(any(state[r]["used"] is not None for r in touched)), len(touched),
           int(used is not None and state[used]["k"] == state[used]["n"]), int(last is not None and unused(state[last])),
           int(used is not None and ROLES[used] == "outlet"), len(state)]
    row += [int(r in state) for r in TASK] + [int(hits(kind, r, config)) for r in TASK] + [int(kind in config["paths"][r][0]) for r in TASK]
    row += [int(kind == k) for k in KINDS]
    return row + ([int(phase(state) == q) for q in PHASES] if with_phase else [])


def grow(rows, depth=DEPTH, leaf=LEAF):
    """Дерево наименьших квадратов: rows = [(признаки, исход 0 или 1, вес)]."""
    n, total = sum(w for *_, w in rows), sum(y * w for _, y, w in rows)
    node = {"value": total / n, "n": n}
    if depth == 0 or n < 2 * leaf or total in (0, n):
        return node
    best = None
    for f in range(len(rows[0][0])):
        for cut in sorted({x[f] for x, *_ in rows})[1:]:
            m = sum(w for x, _, w in rows if x[f] >= cut)
            if m < leaf or n - m < leaf:
                continue
            a = sum(y * w for x, y, w in rows if x[f] >= cut)
            gain = a * a / m + (total - a) ** 2 / (n - m) - total * total / n
            if best is None or gain > best[0] + 1e-12:
                best = (gain, f, cut)
    if best is None or best[0] <= 1e-9:
        return node
    _, f, cut = best
    return {"feature": f, "cut": cut, "low": grow([r for r in rows if r[0][f] < cut], depth - 1, leaf),
            "high": grow([r for r in rows if r[0][f] >= cut], depth - 1, leaf)}


def value(tree, row):
    while "feature" in tree:
        tree = tree["high"] if row[tree["feature"]] >= tree["cut"] else tree["low"]
    return tree["value"]


def forest(samples, with_phase, seed):
    """Среднее TREES деревьев; каждое обучено на повторной выборке обучающих блоков."""
    rng = random.Random(f"choice106-forest-{seed}")
    data = [[(tuple(features(k, s["state"], s["config"], with_phase)), s["reached"][k]) for k in KINDS] for s in samples]
    out = []
    for _ in range(TREES):
        weight = {}
        for _ in samples:
            for row in data[rng.randrange(len(samples))]:
                weight[row] = weight.get(row, 0) + 1
        out.append(grow([(x, y, w) for (x, y), w in sorted(weight.items())]))
    return out


def by_forest(trees, state, config, lot, with_phase):
    score = {}
    for k in KINDS:
        row = features(k, state, config, with_phase)
        score[k] = sum(value(t, row) for t in trees)
    return min(KINDS, key=lambda k: (round(score[k], 9), lot.index(k)))


def table(samples):
    """Для каждой фазы вид с наименьшей долей целей в обучающих блоках; если событий нет, по всем блокам; при равенстве порядок KINDS."""
    out = {}
    for q in PHASES + ("none",):
        part = [s for s in samples if phase(s["state"]) == q] or samples
        out[q] = min(KINDS, key=lambda k: (sum(s["reached"][k] for s in part) / len(part), KINDS.index(k)))
    return out
