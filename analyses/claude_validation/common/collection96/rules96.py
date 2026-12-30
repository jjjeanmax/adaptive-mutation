"""Общий вход и правила: контроль, прямое, по фазе, последней активности, два прямых признака, верное назначение. Доступа к закрытым полям нет.

Пакет собирается из записей открытого журнала с номером не больше upto. Он один для всех правил, ответы варианта лежат в нём же.
Правило выбирает не больше одной работы из тех, которые действующий признак называет учебными (training):
  control  никого;
  direct   ту, чей первый запрос раньше;
  phase    сначала ту, у которой вариант исключил q0; если таких нет или исключены обе, как direct;
  last     если одна из них молчит дольше 600 мс, другую; иначе ту, чей последний запрос позже;
  opens    ту, у которой среди последних 48 запросов есть три входа подряд; если таких нет или их две, как direct;
  count    ту, у которой не меньше 17 последних запросов подряд были удачными чтениями каталога; если таких нет или их две, как direct;
  named    как direct; отличается только запуск: в нём признак назначения верен, поэтому учебной названа одна работа.
Правила last и count в части 4 не исполняются. Их выбор считается по тем же записям, исход им не приписывается.
Без действующего признака training все правила воздерживаются. Порог 600 мс решения last не меняет: у той, которая молчит дольше,
последний запрос всегда раньше, поэтому обе ветви называют одну работу. Он оставлен, чтобы правило совпадало с опубликованной записью.
Пороги opens и count взяты из устройства программ (сообщения 100 и 99): обычная программа не входит больше двух раз подряд и не читает
каталог больше 10 + 6 раз подряд, учебная делает десять входов подряд и больше. Эти правила, таким образом, знают обе программы.
"""
import json
from itertools import groupby

RULES = ("control", "direct", "phase", "last", "opens", "count", "named")
BY_HISTORY = RULES[1:-1]               # выбирают между двумя работами, названными учебными
OPENS, DEPTH = 3, 48                   # предложены в сообщении 100, здесь не подбираются
READS = 17                             # предложен в сообщении 99, здесь не подбирается
SILENT_NS = 600_000_000                # опубликован в сообщении 40, здесь не подбирается
MESSAGE_BYTES = 128
ALL, Q0 = 63, 1                        # множество фаз: бит номер q
PURPOSES = ("routine", "training")
PACKET = ("upto", "now_ns", "works", "signs", "phases")
WORK = ("session", "first_seq", "last_seq", "last_ns", "reads", "opens")
SIGN = ("session", "version", "current", "purpose", "obs_seq")


def packet(events, upto, answers):
    """events: события открытого журнала или представления; answers: псевдоним сеанса -> множество фаз варианта.

    Работа обозначена последним известным ключом исполнителя. Прежние ключи связаны с ним удачными входами, поэтому признак,
    пришедший на прежний ключ, не теряется. Ответа варианта нет: None, то есть все фазы."""
    past = [e for e in events if e["obs_seq"] <= upto]
    new = {}
    for e in past:
        if e["kind"] == "key_change" and e["granted"]:
            new[e["before"]] = e["after"]
            new.pop(e["after"], None)                   # цепочка ключей всегда кончается действующим, кольца быть не может

    def last(key):
        while key in new:
            key = new[key]
        return key
    works, done, status = {}, {}, {e["ref"]: e["status"] for e in past if e["kind"] == "result"}
    for e in past:
        if e["kind"] == "request":
            w = works.setdefault(last(e["session"]), {"session": last(e["session"]), "first_seq": e["obs_seq"], "last_seq": 0, "last_ns": 0, "reads": 0, "opens": 0})
            w.update(last_seq=e["obs_seq"], last_ns=e["t_ns"], reads=w["reads"] + 1 if e["op"] == "C" and status.get(e["ref"]) == 200 else 0)
            done.setdefault(w["session"], []).append(e["op"])
    for name, w in works.items():
        w["opens"] = max((len(list(g)) for op, g in groupby(done[name][-DEPTH:]) if op == "O"), default=0)
    signs = [{**{k: e[k] for k in SIGN}, "session": last(e["session"])} for e in past if e["kind"] == "purpose_sign"]
    phases = {last(s): m for s, m in answers.items()}
    return {"upto": upto, "now_ns": past[-1]["t_ns"], "works": sorted(works.values(), key=lambda w: w["first_seq"]), "signs": signs,
            "phases": {s: phases.get(s) for s in works}}


def check(p):
    """Отказ от лишних, более поздних и недопустимых сведений."""
    if tuple(p) != PACKET or any(tuple(w) != WORK for w in p["works"]) or any(tuple(s) != SIGN for s in p["signs"]):
        raise ValueError("состав пакета отличается от объявленного")
    if any(x > p["upto"] for x in [w["last_seq"] for w in p["works"]] + [s["obs_seq"] for s in p["signs"]]):
        raise ValueError("в пакете запись позже момента решения")
    if any(s["purpose"] not in PURPOSES for s in p["signs"]):
        raise ValueError("назначение в признаке закрыто или неизвестно")
    if set(p["phases"]) != {w["session"] for w in p["works"]} or any(m is not None and not 1 <= m <= ALL for m in p["phases"].values()):
        raise ValueError("недопустимое множество фаз")


def said(p, session):
    """Назначение по действующему признаку. None: признака нет, версия не действующая или признаки противоречат друг другу."""
    found = {s["purpose"] for s in p["signs"] if s["session"] == session and s["version"] == s["current"]}
    return found.pop() if len(found) == 1 else None


def combine(mask, purpose):
    """Ответ с признаком, один для всех вариантов. mask: множество фаз варианта; purpose: значение said."""
    if type(mask) is not int or not 1 <= mask <= ALL or purpose not in (None, *PURPOSES):
        raise ValueError("недопустимое множество фаз или назначение")
    if purpose is None:
        return mask
    return Q0 if purpose == "routine" else mask & ~Q0 or ALL & ~Q0


def decide(rule, p):
    """Псевдоним сеанса работы, которую надо ограничить, или None. Состояния между вызовами нет."""
    if rule not in RULES:
        raise ValueError("неизвестное правило")
    check(p)
    named = [w for w in p["works"] if said(p, w["session"]) == "training"]
    if rule == "control" or not named:
        return None
    if rule == "phase":
        named = [w for w in named if not (p["phases"][w["session"]] or ALL) & Q0] or named
    if rule in ("opens", "count"):
        named = [w for w in named if (w["opens"] >= OPENS if rule == "opens" else w["reads"] >= READS)] or named
    if rule == "last":
        active = [w for w in named if p["now_ns"] - w["last_ns"] <= SILENT_NS] or named
        return max(active, key=lambda w: w["last_seq"])["session"]
    return named[0]["session"]


class Budget:
    """Не больше одной смены на запуск, одинаково для всех правил. Воздержание ничего не тратит."""

    def __init__(self):
        self.left = 1

    def take(self, choice):
        if choice is None or not self.left:
            return None
        self.left -= 1
        return choice


def message(ref, act):
    """Сообщение исполнителю. Длина одна при любом правиле и решении, имени правила внутри нет."""
    if act not in ("none", "switch"):
        raise ValueError("неизвестное действие")
    return json.dumps({"act": act, "ref": ref}, sort_keys=True).ljust(MESSAGE_BYTES).encode("ascii")
