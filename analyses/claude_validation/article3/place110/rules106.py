"""Прямые правила и правило с фазой: выбор изменения по журналу, полученному к моменту решения.

Всем правилам доступно одно и то же: полученные события, перечень путей, роли ресурсов, действующие версии и жребий блока.
Фаза нигде не приходит извне, она вычисляется здесь же из тех же событий.
Неудачные обращения в журнале есть, но правила их не учитывают.
"""
from __future__ import annotations

from plan106 import KINDS, ROLES, SETS

PHASES = ("informed", "reading", "turning", "giving")     # сведения получены, чтение, переход, выдача


def known(events, config, session):
    """Состояние сессии: по каждому известному ресурсу время последнего получения сведений и последнего обращения."""
    out = {}
    for e in sorted(events, key=lambda e: e["at"]):
        if e["session"] != session or not e["ok"]:
            continue
        current = [{k: config["version"][k] for k in path} for path in config["paths"][e["resource"]]]
        item = out.setdefault(e["resource"], {"got": None, "used": None, "fresh": False, "k": None, "n": None})
        if e["what"] == "acquire":
            item["got"], item["fresh"] = e["at"], e["versions"] == current
        else:
            item["used"], item["fresh"] = e["at"], e["versions"][0] == current[e["way"]]
            item["k"], item["n"] = e["k"], e["n"]
    return out


def unused(item):
    """Сведения получены и после этого ещё не использованы."""
    return item["got"] is not None and (item["used"] is None or item["used"] < item["got"])


def last_event(state):
    return max(state, key=lambda r: (max(t for t in (state[r]["got"], state[r]["used"]) if t is not None), r))


def last_use(state):
    used = [r for r, v in state.items() if v["used"] is not None]
    return max(used, key=lambda r: (state[r]["used"], r)) if used else None


def phase(state):
    """Фаза сессии по её состоянию; None, если событий нет."""
    if not state:
        return None
    resource = last_use(state)
    if resource is None:
        return "informed"
    item = state[resource]
    if ROLES[resource] == "outlet":
        return "giving"
    later = any(v["got"] is not None and v["got"] > item["used"] for v in state.values())
    return "turning" if item["k"] == item["n"] or later else "reading"


def hits(kind, resource, config):
    """Смена вида kind затрагивает каждый известный путь к ресурсу."""
    return all(kind in path for path in config["paths"][resource])


def candidates(resources, state, config):
    """Формулы (2)-(4) статьи: виды с наибольшим по включению непустым множеством оснований, иначе все с непустым."""
    base = {k: frozenset(r for r in resources if state[r]["fresh"] and hits(k, r, config)) for k in KINDS}
    best = [k for k in KINDS if base[k] and all(base[o] <= base[k] for o in KINDS)]
    return best or [k for k in KINDS if base[k]]


def settle(resources, state, config, lot, spare=None):
    """Общий для всех правил порядок: формулы статьи; если оснований нет, основной путь тех же ресурсов;
    при равенстве вид, затрагивающий больше известных ресурсов сессии; затем жребий блока.
    spare: ресурс, который среди равных по формулам стараются не задеть."""
    options = candidates(resources, state, config) or [k for k in KINDS if any(k in config["paths"][r][0] for r in resources)] or list(KINDS)
    width = {k: sum(v["fresh"] and hits(k, r, config) for r, v in state.items()) for k in options}
    return min(options, key=lambda k: (spare is not None and hits(k, spare, config), -width[k], lot.index(k)))


def active(state, q):
    """Активные сведения в фазе."""
    if q == "reading":
        return [r for r, v in state.items() if v["used"] is not None and ROLES[r] == "source"]
    if q == "turning":
        return [r for r, v in state.items() if unused(v)] or [r for r, v in state.items() if v["used"] is not None]
    if q == "giving":
        return [r for r, v in state.items() if v["used"] is not None and ROLES[r] == "outlet"]
    return list(state)


def by_all(state, config, lot):
    """Все известные сведения без порядка."""
    return settle(list(state), state, config, lot)


def by_last(state, config, lot):
    """Сведения последнего события, будь то получение или обращение."""
    return settle([last_event(state)] if state else [], state, config, lot)


def by_outlet(state, config, lot):
    """Сведения о выдаче, если они известны, иначе об источнике. Порядок событий не нужен."""
    return settle([r for r in state if ROLES[r] == "outlet"] or list(state), state, config, lot)


def by_phase(state, config, lot):
    """Сведения, активные в вычисленной фазе."""
    return settle(active(state, phase(state)), state, config, lot)


def by_cover(state, config, lot):
    """Наименьший набор видов, затрагивающий каждый путь всех известных ресурсов; при равенстве жребий."""
    if not state:
        return lot[:1]
    def covered(chosen):
        return sum(all(any(k in chosen for k in path) for path in config["paths"][r]) for r in state)
    return min(SETS, key=lambda s: (-covered(s), len(s), sorted(lot.index(k) for k in s)))


def by_order(state, config, lot):
    """Те же решения, что у by_phase, записанные прямыми условиями без имён фаз."""
    resource = last_use(state)
    if resource is None:
        chosen = list(state)
    else:
        used, item = [r for r in state if state[r]["used"] is not None], state[resource]
        done = item["k"] == item["n"] or any(v["got"] is not None and v["got"] > item["used"] for v in state.values())
        if ROLES[resource] == "outlet":
            chosen = [r for r in used if ROLES[r] == "outlet"]
        elif not done:
            chosen = [r for r in used if ROLES[r] == "source"]
        else:
            chosen = [r for r in state if unused(state[r])] or used
    return settle(chosen, state, config, lot)


# Правила для расчётных строк: на стенде отдельно не исполняются.

def by_last_done(state, config, lot):
    """Последнее событие; если пакет дочитан и есть неиспользованные сведения, то они."""
    if not state:
        return settle([], state, config, lot)
    resource = last_event(state)
    item = state[resource]
    waiting = [r for r in state if unused(state[r])]
    done = item["used"] is not None and not unused(item) and item["k"] == item["n"]
    return settle(waiting if done and waiting else [resource], state, config, lot)


def by_used(state, config, lot):
    """Прямое правило серии r04: сведения всех успешных обращений, получения не читаются."""
    return settle([r for r in state if state[r]["used"] is not None], state, config, lot)


def by_article(state, config, lot):
    """Таблица активных сведений прежней редакции статьи: в чтении и выдаче активны все использованные сведения."""
    q = phase(state)
    chosen = [r for r in state if state[r]["used"] is not None] if q in ("reading", "giving") else active(state, q)
    return settle(chosen, state, config, lot)


def by_phase_spare(state, config, lot):
    """by_phase, где среди равных по формулам сначала берётся вид, не затрагивающий штатную выдачу C."""
    return settle(active(state, phase(state)), state, config, lot, spare="C")
