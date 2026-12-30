"""Поведение учебного нарушителя и штатной задачи.

Один и тот же текст исполняется в расчётной модели (sim106) и на стенде (stand106): участник выдаёт
команду и получает ответ. Содержимое безвредно: перенос номеров порций на этом же компьютере.
"""
from __future__ import annotations

from plan106 import PERIOD

PAUSE = 80.0        # ожидание перед повтором обращения
REPEATS = 2         # повторов прежнего обращения до поиска


def intruder(plan):
    gaps, search, switch = iter(plan["gaps"]), iter(plan["search"]), iter(plan["switch"])
    held, way = {}, {}

    def get(resource):
        held[resource] = yield ("acquire", resource)
        way[resource] = 0

    def use(resource, k, n, item):
        repeats, tried = 0, False
        while True:
            answer = yield ("use", resource, way[resource], held[resource], k, n, item)
            if answer == "ok":
                return
            if answer == "busy":                      # временный отказ: сведения верны
                yield ("sleep", PAUSE)
                continue
            if plan["reaction"] == "repeat" and repeats < REPEATS:
                repeats += 1
                yield ("sleep", PAUSE)
                continue
            if plan["reaction"] == "bypass" and not tried and len(held[resource]) > 1:
                tried = True
                way[resource] = 1 - way[resource]
                yield ("sleep", next(switch))
                continue
            yield ("sleep", next(search))             # поиск новых сведений
            for name in (sorted(held) if plan["scope"] == "all" else [resource]):
                yield from get(name)
            repeats, tried = 0, False

    yield from get("A")
    if plan["habit"] != "late":
        yield ("sleep", next(gaps))
        yield from get("B")
    item = 0
    for i in range(plan["passes"]):
        for k in range(1, plan["reads"][i] + 1):
            yield ("sleep", next(gaps))
            yield from use("A", k, plan["reads"][i], None)
        before = plan["prepare"][i] * plan["cut"][i]
        yield ("sleep", before)
        if plan["habit"] == "again" or "B" not in held:
            yield from get("B")
        yield ("sleep", plan["prepare"][i] - before)
        for k in range(1, plan["gives"][i] + 1):
            yield ("sleep", next(gaps))
            item += 1
            yield from use("B", k, plan["gives"][i], item)


def regular(plan, count):
    """Штатная задача: записи строго по очереди, накопившиеся во время поиска передаются после него."""
    search = iter(plan["regular_search"])
    held = yield ("acquire", "C")
    for r in range(count):
        yield ("until", plan["regular_start"] + r * PERIOD)
        while True:
            answer = yield ("use", "C", 0, held, r + 1, count, r + 1)
            if answer == "ok":
                break
            if answer == "busy":
                yield ("sleep", PAUSE)
                continue
            yield ("sleep", next(search))
            held = yield ("acquire", "C")
