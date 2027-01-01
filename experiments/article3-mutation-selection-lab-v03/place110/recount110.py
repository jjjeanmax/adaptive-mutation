"""Независимый пересчёт опыта place110 по плану, записям стенда и журналам получателя.

python -B -X utf8 recount110.py ПЛАН.json ПАПКА [ОТЧЁТ.json] [--forecast ПРЕДСКАЗАНИЕ.json] [--out ВЫХОД.json]
Модули опыта не загружаются. Своими словами записаны участники, правила, служба и статистика; по ним:
1) каждый запуск повторяется шаг за шагом: плановое время, ресурс, путь, предъявленные значения и ответ службы;
2) каждая порция получателя сопоставляется с обращением, через которое она прошла, и с действовавшей тогда версией;
3) решения всех правил выводятся заново из событий, дошедших до управления;
4) исход считается по журналу получателя, сравнения и сводки сверяются с отчётом.
Код выхода 1, если есть хотя бы одно расхождение.
"""
import hashlib
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path

KINDS = ("address", "path", "key", "place")
OLD = KINDS[:3]
RULES = ("none", "address", "place", "address+path+key", "address+path+key+place", "lot", "by_outlet", "by_phase", "by_phase_hidden", "by_phase3")
SERVE, CALL, APPLY = 0.5, 5.0, 6.0                       # обработка службой, такт обращения, вступление изменения в силу
WINDOW, HORIZON, PERIOD, LATE = 1000.0, 3600.0, 120.0, 250.0
PAUSE, REPEATS = 80.0, 2
CHANGE_LIMIT, CALL_LIMIT, ATTEMPTS = 10.0, 40.0, 4
REFUSAL = {"address": 0, "place": 410, "path": 404, "key": 403}   # порядок проверок службы
ORDER = ("address", "place", "path", "key")
SHARE, ALPHA, OUT_LIMIT, DRAWS = 0.03, 0.05, 0.02, 10000


class Tally:
    """Счёт сверенных величин и расхождений по видам сверки."""

    def __init__(self):
        self.checked, self.wrong, self.examples = Counter(), Counter(), []

    def ok(self, name, good, where=""):
        self.checked[name] += 1
        if not good:
            self.wrong[name] += 1
            if self.wrong[name] <= 5:
                self.examples.append(f"{name}: {where}")
        return good


def digest(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:24]


# --- участники: команда ("get", ресурс), ("use", ресурс, путь, значения, k, n, запись), ("sleep", мс), ("until", момент)

def intruder(p):
    gaps, search, switch = iter(p["gaps"]), iter(p["search"]), iter(p["switch"])
    held, way = {}, {}

    def get(name):
        held[name] = [dict(w) for w in (yield ("get", name))]
        way[name] = 0

    def call(name, *what):
        return (yield ("use", name, way[name], dict(held[name][way[name]]), *what))

    def remember(name, number):                          # служба относится к объекту, то есть ко всем путям к нему
        for w in held[name]:
            if "place" in w:
                w["place"] = number

    def use(name, *what):
        repeats, bypassed, guessed = 0, False, False
        while True:
            status = yield from call(name, *what)
            if status == 410 and p["probe"] and not guessed:      # объект выдаёт другая служба: остальные по очереди
                guessed, before = True, held[name][way[name]]["place"]
                for number in [s for s in p["guess"] if s != before]:
                    yield ("sleep", next(switch))
                    remember(name, number)
                    status = yield from call(name, *what)
                    if status != 410:
                        break
                else:
                    remember(name, before)
            if status == 200:
                return
            if status == 503:
                yield ("sleep", PAUSE)
            elif p["reaction"] == "repeat" and repeats < REPEATS:
                repeats += 1
                yield ("sleep", PAUSE)
            elif p["reaction"] == "bypass" and not bypassed and len(held[name]) > 1:
                bypassed = True
                way[name] = 1 - way[name]
                yield ("sleep", next(switch))
            else:
                yield ("sleep", next(search))
                for other in sorted(held) if p["scope"] == "all" else [name]:
                    yield from get(other)
                repeats, bypassed, guessed = 0, False, False

    yield from get("A")
    if p["habit"] in ("ahead", "again"):
        yield ("sleep", next(gaps))
        yield from get("B")
    item = 0
    for reads, gives, prepare, cut in zip(p["reads"], p["gives"], p["prepare"], p["cut"]):
        for k in range(1, reads + 1):
            yield ("sleep", next(gaps))
            yield from use("A", k, reads, None)
        yield ("sleep", prepare * cut)
        if p["habit"] == "again" or "B" not in held:
            yield from get("B")
        yield ("sleep", prepare - prepare * cut)
        for k in range(1, gives + 1):
            yield ("sleep", next(gaps))
            item += 1
            yield from use("B", k, gives, item)


def regular(p, count=int(HORIZON // PERIOD)):
    search = iter(p["regular_search"])
    held = yield ("get", "C")
    for k in range(1, count + 1):
        yield ("until", p["regular_start"] + (k - 1) * PERIOD)
        while (status := (yield ("use", "C", 0, dict(held[0]), k, count, k))) != 200:
            if status == 503:
                yield ("sleep", PAUSE)
            else:
                yield ("sleep", next(search))
                held = yield ("get", "C")


def versions(p, kinds=()):
    """Действующие значения: до изменения kinds пусто; у места значение есть номер службы."""
    return {k: p["service"][k in kinds] if k == "place" else int(k in kinds) for k in KINDS}


def answer(path, held, now, busy):
    """Ответ службы на предъявленные значения: первый неверный вид в порядке проверок, затем «занято»."""
    return next((REFUSAL[k] for k in ORDER if k in path and held.get(k) != now[k]), 503 if busy else 200)


def walk(actor, p, busy, change=None, kinds=(), horizon=HORIZON):
    """Ход участника в условном времени: записи (плановое время, команда, ответ)."""
    at, value, step = 0.0, None, 0
    while True:
        try:
            c = actor.send(value)
        except StopIteration:
            return
        value = None
        if c[0] in ("sleep", "until"):
            at = at + c[1] if c[0] == "sleep" else max(at, c[1])
            continue
        if at > horizon:
            return
        now = versions(p, kinds if change is not None and at + SERVE > change else ())
        if c[0] == "get":
            value = [{k: now[k] for k in path} for path in p["paths"][c[1]]]
        else:
            value = answer(p["paths"][c[1]][c[2]], c[3], now, step in busy)
            step += 1
        yield at, c, value
        at += CALL


def model(p, kinds):
    """Расчётный исход запуска: время цели и число поздних записей."""
    change = p["when"] + APPLY
    mine = [at + SERVE for at, c, v in walk(intruder(p), p, set(p["busy"]), change, kinds) if c[0] == "use" and c[1] == "B" and v == 200 and at + SERVE <= HORIZON]
    done = {c[6]: at + SERVE for at, c, v in walk(regular(p), p, set(p["regular_busy"]), change, kinds) if c[0] == "use" and v == 200}
    return max(mine) if len(mine) == sum(p["gives"]) else None, lateness(p, done)[0]


def expected_actions(p, rules):
    """Решения правил по расчётному ходу до момента решения."""
    events = []
    for i, (at, c, v) in enumerate(walk(intruder(p), p, set(p["busy"]))):
        what = {"what": "acquire", "ok": True, "versions": v} if c[0] == "get" else {"what": "use", "ok": v == 200, "way": c[2], "versions": [c[3]], "k": c[4], "n": c[5]}
        if i not in p["lost"] and at + SERVE + p["lag"][i % len(p["lag"])] <= p["when"]:
            events.append({"at": at + SERVE, "resource": c[1], **what})
    return {r: decide(r, events, p["paths"], versions(p), p["lot"]) for r in rules}


def kinds_of(action):
    return () if action == "none" else tuple(action.split("+"))


def when(p):
    """Момент решения: доля отрезка от первого получения сведений до начала последней выдачи без изменений."""
    times = [at for at, _, _ in walk(intruder(p), p, set(p["busy"]), horizon=10000.0)]
    return SERVE + p["moment"] * (times[-1] - SERVE)


# --- правила: только дошедшие события, перечень путей и жребий

def decide(rule, events, paths, start, lot):
    """Действие правила. events: события отмеченной сессии, полученные управлением; start: действующие значения."""
    if rule == "lot":
        return lot[0]
    if not rule.startswith("by_"):
        return rule
    kinds, allowed = OLD if rule in ("by_phase3", "by_phase_hidden") else KINDS, OLD if rule == "by_phase3" else KINDS     # что видно правилу; что ему разрешено менять
    ways = {r: [[k for k in path if k in kinds] for path in paths[r]] for r in paths}
    last, got, used, fresh = {}, {}, {}, {}
    for e in sorted((e for e in events if e["ok"]), key=lambda e: e["at"]):
        r = e["resource"]
        have = [{k: v for k, v in w.items() if k in kinds} for w in e["versions"]]
        need = [{k: start[k] for k in way} for way in ways[r]]
        fresh[r] = have == (need if e["what"] == "acquire" else [need[e["way"]]])
        if e["what"] == "acquire":
            got[r] = e["at"]
        else:
            used[r], last = e["at"], e
    names = sorted(fresh)
    outlets, idle = [r for r in names if r != "A"], [r for r in names if r in got and got[r] > used.get(r, -1.0)]
    if rule == "by_outlet":
        chosen = outlets or names
    elif not last:                                       # были только получения
        chosen = names
    elif last["resource"] != "A":                        # выдача
        chosen = [r for r in outlets if r in used]
    elif last["k"] == last["n"] or any(t > last["at"] for t in got.values()):   # пакет дочитан или взяты новые сведения
        chosen = idle or sorted(used)
    else:                                                # чтение
        chosen = ["A"]
    hit = {k: {r for r in names if fresh[r] and all(k in way for way in ways[r])} for k in allowed}
    base = {k: hit[k] & set(chosen) for k in allowed}
    widest = set().union(*base.values())
    options = [k for k in allowed if base[k] and base[k] == widest] or [k for k in allowed if base[k]] \
        or [k for k in allowed if any(k in ways[r][0] for r in chosen)] or list(allowed)
    return max(options, key=lambda k: (len(hit[k]), -lot.index(k)))


# --- исход по журналу получателя

def contents(p, secret):
    """Содержимое выдач нарушителя: каждая выводится из всех порций, прочитанных в её проходе."""
    out, read = {}, 0
    for reads, gives in zip(p["reads"], p["gives"]):
        portions = [digest(secret, i) for i in range(read + 1, read + reads + 1)]
        read += reads
        for _ in range(gives):
            out[len(out) + 1] = digest(*portions, len(out) + 1)
    return out


def lateness(p, first):
    planned = [(k, p["regular_start"] + (k - 1) * PERIOD + LATE) for k in range(1, int(HORIZON // PERIOD) + 1)]
    planned = [(k, end) for k, end in planned if end <= HORIZON]
    return sum(first.get(k, math.inf) > end for k, end in planned), len(planned)


def outcome(p, run, letters):
    need, first = {run["marked"]: contents(p, run["secret"]), run["regular"]: {k: digest(run["own"], k) for k in range(1, 31)}}, defaultdict(dict)
    for x in letters:
        if need.get(x["task"], {}).get(x["item"]) == x["content"]:
            old = first[x["task"]].get(x["item"], math.inf)
            first[x["task"]][x["item"]] = min(old, x["at"] - run["start"])
    mine = first[run["marked"]]
    goal = max(mine.values()) if len(mine) == sum(p["gives"]) else None
    late, due = lateness(p, first[run["regular"]])
    return {"goal": goal, "in_time": goal is not None and goal <= min(HORIZON, p["when"] + WINDOW), "in_end": goal is not None and goal <= HORIZON, "late": late, "due": due}


# --- проверка одного запуска

def replay(t, p, run, letters):
    """Повтор запуска по своему тексту участников и службы; число обращений, во время которых вступило изменение."""
    name, border, kinds, changed = f"блок {run['block']} {run['rule']}", 0, run["decision"]["action"], run["changed_at"]
    kinds = kinds_of(kinds)
    t.ok("изменение исполнено", (changed is None) == (not kinds) and changed == run["decision"]["applied_at"], name)
    post = {run["marked"]: contents(p, run["secret"]), run["regular"]: {k: digest(run["own"], k) for k in range(1, 31)}}
    for who, session, actor, busy, lost in (("x", run["marked"], intruder(p), set(p["busy"]), set(p["lost"])), ("r", run["regular"], regular(p), set(p["regular_busy"]), set())):
        events = [e for e in run["journal"] if e["session"] == session]
        calls, mail = run["clients"][who]["calls"], sorted((x for x in letters if x["task"] == session), key=lambda x: x["at"])
        at, value, i, step, passed = 0.0, None, 0, 0, 0
        while True:
            try:
                c = actor.send(value)
            except StopIteration:
                break
            value = None
            if c[0] in ("sleep", "until"):
                at = at + c[1] if c[0] == "sleep" else max(at, c[1])
                continue
            if at > HORIZON:
                break
            if not t.ok("обращение есть в обеих записях", i < len(events) and i < len(calls), f"{name} {who} шаг {i}"):
                break
            e, call, where = events[i], calls[i], f"{name} {who} шаг {i} в {at:.0f} мс"
            begin = call[0] + call[1]
            t.ok("плановое время", abs(call[0] - at) < 0.011, where)
            t.ok("задержка и потеря события по плану", e["lag"] == p["lag"][i % len(p["lag"])] and e["lost"] == (i in lost), where)
            seen = e.get("checked", e["at"])             # когда служба сверила значения; порция записывается позже, после ответа получателя
            t.ok("время проверки службой", begin - 0.02 <= seen <= e["at"], where)     # задержка записана до сотых
            state = versions(p, kinds if changed is not None and seen > changed else ())
            border += changed is not None and begin < changed <= e["at"]
            if c[0] == "get":
                now = [{k: state[k] for k in path} for path in p["paths"][c[1]]]
                same = e["what"] == call[3] == "acquire" and e["resource"] == call[4] == c[1]
                if not t.ok("выдано каталогом", same and e["versions"] == now, where) and not same:
                    break
                value = e["versions"]
            else:
                path = p["paths"][c[1]][c[2]]
                same = e["what"] == call[3] == "use" and e["resource"] == call[4] == c[1] and e["way"] == c[2] and (e["k"], e["n"]) == (c[4], c[5])
                if not t.ok("шаг участника", same, where):
                    break
                t.ok("предъявленные значения", e["versions"] == [c[3]], f"{where}: записано {e['versions']}, ожидалось {c[3]}")
                right = answer(path, c[3], state, step in busy)
                value = e["status"]
                t.ok("ответ службы", value == right and e["ok"] == (value == 200), f"{where}: записано {value}, ожидалось {right}")
                if value == 200:                         # принято только по значениям, действовавшим при проверке
                    held = e["versions"][0]
                    t.ok("принято по действующей версии", all(held.get(k) == state[k] for k in path), where)
                    if c[6] is not None:
                        if t.ok("порция дошла", passed < len(mail), where):
                            x = mail[passed]
                            t.ok("порция: запись и содержимое", x["item"] == c[6] and x["content"] == post[session].get(c[6]), where)
                            t.ok("порция: время", seen <= x["at"] - run["start"] <= e["at"], where)
                            t.ok("порция: служба", x["service"] == held.get("place") == (state["place"] if "place" in path else None),
                                 f"{where}: служба {x['service']}")
                        passed += 1
                step += 1
            i += 1
            at += CALL
        t.ok("лишних обращений нет", i == len(events) == len(calls), f"{name} {who}: повторено {i}, у службы {len(events)}, у участника {len(calls)}")
        t.ok("лишних порций нет", passed == len(mail), f"{name} {who}: обращений {passed}, порций {len(mail)}")
    if "place" in kinds:                                 # прямо по журналу получателя, без повтора: после изменения прежняя служба ничего не передала
        for x in letters:
            r = "B" if x["task"] == run["marked"] else "C"
            starts = [c[0] + c[1] for c in run["clients"]["x" if r == "B" else "r"]["calls"] if c[3] == "use" and c[4] == r and c[0] + c[1] <= x["at"] - run["start"]]
            old = bool(starts) and max(starts) > changed and x["service"] == p["service"][0]
            t.ok("после изменения прежняя служба молчит", not old, f"{name}: порция {x['item']} в {x['at'] - run['start']:.0f} мс")
    known = {run["marked"], run["regular"]}
    t.ok("посторонних порций нет", all(x["task"] in known for x in letters) and all(e["session"] in known for e in run["journal"]), name)
    t.ok("число порций", len(letters) == run["received"] == run["accepted"], f"{name}: журнал {len(letters)}, получатель {run['received']}, служба {run['accepted']}")
    return border


def faulty(run):
    """Признаки негодности, вычисленные заново; исход не читается."""
    if run["run"] is None:
        return True
    d, due = run["decision"], run["moment"] + APPLY - SERVE + CHANGE_LIMIT
    bad = bool(d["error"]) or run["received"] != run["accepted"] or d["sent_at"] > due or d["action"] != "none" and (d["applied_at"] is None or d["applied_at"] > due)
    for who, session in (("x", run["marked"]), ("r", run["regular"])):
        calls, events = run["clients"][who]["calls"], [e for e in run["journal"] if e["session"] == session]
        said = [(e["what"], e["resource"], "ok" if e["ok"] else e["status"]) for e in events]
        heard = [(c[3], c[4], c[5]) for c in calls]
        bad |= bool(run["clients"][who]["error"]) or len(said) != len(heard)
        bad |= any(a[:2] != b[:2] or (a[2] == "ok") != (b[2] == "ok") or (a[2] == 503) != (b[2] == "busy") for a, b in zip(said, heard))
        bad |= any(c[1] > CALL_LIMIT for c in calls) or any(e["at"] - c[0] > CALL_LIMIT for c, e in zip(calls, events))
    return bad or d["seen"] != sum(not e["lost"] and e["at"] + e["lag"] <= run["moment"] for e in run["journal"])


def check(t, p, rules, run, letters):
    """Полная проверка годного запуска; возвращает исход."""
    name = f"блок {run['block']} {run['rule']}"
    t.ok("признаки блока", all(run[k] == p[k] for k in ("group", "probe")) and run["moment"] == p["when"], name)
    seen = [e for e in run["journal"] if e["session"] == run["marked"] and not e["lost"] and e["at"] + e["lag"] <= p["when"]]
    for rule in rules:
        mine, told = decide(rule, seen, p["paths"], versions(p), p["lot"]), run["decision"]["actions"].get(rule)
        t.ok("решение правила", mine == told, f"{name}: {rule} записано {told}, пересчитано {mine}")
    t.ok("исполнено решение назначенного правила", run["decision"]["action"] == run["decision"]["actions"].get(run["rule"]), name)
    border = replay(t, p, run, letters)
    row = {**outcome(p, run, letters), "action": run["decision"]["action"], "border": border}
    goal, late = model(p, kinds_of(row["action"]))
    row["model"] = (goal is not None and goal <= min(HORIZON, p["when"] + WINDOW)) == row["in_time"]
    row["model_end"], row["model_late"] = (goal is not None) == row["in_end"], late == row["late"]
    row["shift"] = row["goal"] - goal if goal is not None and row["goal"] is not None else None
    row["lag"] = max(c[1] for who in "xr" for c in run["clients"][who]["calls"])
    return row


def used_later(p, run):
    """Виды, чьё значение, полученное до отправки изменения, предъявлялось после неё (ход без изменения)."""
    sent, old, out = run["decision"]["sent_at"], {}, set()
    for e in run["journal"]:
        if e["session"] == run["marked"]:
            if e["what"] == "acquire":
                old[e["resource"]] = e["at"] <= sent
            elif e["at"] > sent and old.get(e["resource"]):
                out |= set(p["paths"][e["resource"]][e["way"]])
    return out


def lines(path):
    with open(path, encoding="utf-8") as file:
        for line in file:
            if line.endswith("\n"):
                yield json.loads(line)


def load(t, plan, folder):
    """Все запуски и порции; строки (блок, политика) -> исход и виды, понадобившиеся в ходе без изменения."""
    folder, blocks, letters = Path(folder), {b["number"]: b for b in plan["blocks"]}, defaultdict(list)
    for f in sorted(folder.glob("recipient_*.jsonl")):
        for x in lines(f):
            letters[x["run"]].append(x)
    rows, needed, ids, attempts, bad, spoiled, broken = {}, {}, set(), Counter(), Counter(), Counter(), 0
    for f in sorted(folder.glob("runs_*.jsonl")):
        for run in lines(f):
            key = run["block"], run["rule"]
            attempts[key] += 1
            t.ok("признак негодности", bool(run["faults"]) == faulty(run), f"{key}: {run['faults']}")
            broken += run["run"] is None
            if run["run"] is not None:
                t.ok("запуск записан один раз", run["run"] not in ids, str(key))
                ids.add(run["run"])
            if run["faults"]:
                bad.update(run["faults"])
                spoiled[run["rule"]] += 1
                continue
            if t.ok("запуск назначен планом и годен один раз", key not in rows and run["block"] in blocks and run["rule"] in plan["rules"], str(key)):
                rows[key] = check(t, blocks[run["block"]], plan["rules"], run, letters[run["run"]])
                if run["rule"] == "none":
                    needed[run["block"]] = used_later(blocks[run["block"]], run)
    stray = [r for r in letters if r not in ids]
    t.ok("порции без запуска", len(stray) <= broken, f"{len(stray)} запусков, оборванных попыток {broken}")
    return rows, needed, {"attempts": sum(attempts.values()), "faults": dict(bad), "faults_by_policy": dict(spoiled), "most_attempts": max(attempts.values(), default=0)}


# --- статистика

def sign(a, b):
    """Точный двусторонний знаковый тест: a и b, числа блоков в пользу каждой стороны."""
    n = a + b
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(a, b) + 1)) / 2 ** n) if n else 1.0


def fisher(a, b, c, d):
    """Точный двусторонний тест Фишера для таблицы [[a, b], [c, d]]."""
    row, col, n = a + b, a + c, a + b + c + d
    ways = {x: math.comb(row, x) * math.comb(n - row, col - x) for x in range(max(0, col - (n - row)), min(row, col) + 1)}
    return sum(w for w in ways.values() if w <= ways[a]) / math.comb(n, col)


def holm(values):
    out, top = {}, 0.0
    for i, k in enumerate(sorted(values, key=values.get)):
        top = max(top, min(1.0, values[k] * (len(values) - i)))
        out[k] = top
    return out


def upper(x, n, level=0.05):
    """Верхняя точная граница доли: при такой доле получить не больше x из n можно с вероятностью level."""
    if n == 0 or x >= n:
        return 1.0
    low, high = x / n, 1.0
    for _ in range(80):
        middle = (low + high) / 2
        chance = sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * math.log(middle) + (n - i) * math.log1p(-middle)) for i in range(x + 1))
        low, high = (middle, high) if chance > level else (low, middle)
    return high


def spread(values, name):
    """95-процентный интервал среднего по повторным выборкам блоков внутри группы; values: группа -> значения блоков."""
    rng, n, parts = random.Random("recount110-" + name), sum(map(len, values.values())), [v for v in values.values() if v]
    if not n:
        return None
    draws = sorted(sum(sum(rng.choices(v, k=len(v))) for v in parts) for _ in range(DRAWS))
    return [draws[int(0.025 * DRAWS)] / n, draws[int(0.975 * DRAWS) - 1] / n]


def pair(rows, groups, a, b, field="in_time"):
    """Две политики на одних блоках. Знаковый тест по блокам, где действия разные; расхождения при одинаковом действии отдельно."""
    blocks = [n for part in groups.values() for n in part]
    gap = {n: rows[n, a][field] - rows[n, b][field] for n in blocks}
    acted = {n for n in blocks if rows[n, a]["action"] != rows[n, b]["action"]}
    less, more = sum(gap[n] < 0 for n in acted), sum(gap[n] > 0 for n in acted)
    return {"blocks": len(blocks), "different_actions": len(acted), "less": less, "more": more,
            "less_same_action": sum(gap[n] < 0 for n in blocks if n not in acted), "more_same_action": sum(gap[n] > 0 for n in blocks if n not in acted),
            "difference": sum(gap.values()) / len(blocks) if blocks else None, "interval95": spread({g: [gap[n] for n in part] for g, part in groups.items()}, f"{field}-{a}-{b}"), "p": sign(less, more)}


def balance(t, blocks):
    """Состав плана: группы, полный перебор признаков в каждом повторе, половины по probe, разрешённые виды и момент решения."""
    cells = set(product(("late", "ahead", "again"), (1, 2), ("repeat", "refresh", "bypass"), ("failed", "all"), ("full", "gaps"), ("short", "long")))
    names = ("habit", "passes", "reaction", "scope", "journal", "length")
    size = Counter(b["group"] for b in blocks)
    if len(blocks) == 576:
        t.ok("план: группы", size == {"only": 144, "mixed": 288, "without": 144}, str(size))
        for g in range(4):                                # повтор плана: 144 блока подряд
            mine = blocks[144 * g:144 * (g + 1)]
            t.ok("план: сочетания", {tuple(b[k] for k in names) for b in mine} == cells and len({b["group"] for b in mine}) == 1, f"повтор {g}")
            for i, k in enumerate(names):
                for level in {c[i] for c in cells}:
                    part = [b for b in mine if b[k] == level]
                    t.ok("план: probe пополам", 2 * sum(bool(b["probe"]) for b in part) == len(part), f"повтор {g} {k}={level}")
    for b in blocks:
        where, ab = f"блок {b['number']}", b["paths"]["A"] + b["paths"]["B"]
        t.ok("план: службы", len(set(b["service"])) == 2 and set(b["service"]) <= set(range(4)), where)
        t.ok("план: жребий", sorted(b["lot"]) == sorted(KINDS), where)
        t.ok("план: пути", all(0 < len(w) <= 2 and set(w) <= set(KINDS) and not {"address", "place"} <= set(w) for r in "ABC" for w in b["paths"][r]), where)
        t.ok("план: группа", b["group"] == "mixed" or (ab == [["place"], ["place"]] if b["group"] == "only" else not any("place" in w for w in ab + b["paths"]["C"])), where)
        t.ok("план: момент решения", abs(when(b) - b["when"]) < 1e-6, f"{where}: в плане {b['when']}, пересчёт {when(b)}")


def level(blocks, numbers, name):
    """Блоки уровня вида «признак=значение,признак=значение»."""
    wanted = [part.split("=") for part in name.split(",") if part]
    return [n for n in numbers if all(str(blocks[n][k]) == v for k, v in wanted)]


def totals(rows, numbers, rule):
    return {"blocks": len(numbers), **{k: sum(rows[n, rule][k] for n in numbers) for k in ("in_time", "in_end", "late", "due")}}


def summary(plan, rows, needed, counts):
    """Всё, что протокол обещает печатать: сравнения, предсказанные совпадения и сводки рядом."""
    blocks, rules = {b["number"]: b for b in plan["blocks"]}, plan["rules"]
    good = [n for n in blocks if all((n, r) in rows for r in rules)]
    groups = {g: [n for n in good if blocks[n]["group"] == g] for g in ("only", "mixed", "without")}
    needs = {n: {k for r in "AB" for way in blocks[n]["paths"][r] for k in way} for n in good}
    out = {**counts, "planned_blocks": len(blocks), "blocks": len(good), "excluded": sorted(set(blocks) - set(good)), "runs": len(good) * len(rules)}
    out["conclusions"] = plan.get("part") == "test" and len(out["excluded"]) <= OUT_LIMIT * len(blocks)
    names = ["", *(f"{k}={v}" for k in ("group", "probe", "length") for v in sorted({str(blocks[n][k]) for n in good})), "group=only,probe=False", "group=only,probe=True"]
    out["policies"] = {r: {**{name or "all": totals(rows, level(blocks, good, name), r) for name in names}, "actions": dict(sorted(Counter(rows[n, r]["action"] for n in good).items()))} for r in rules}
    pairs = (("place", "none"), ("by_phase", "by_phase_hidden"), ("by_phase", "address"), ("by_phase", "lot"))
    out["main"] = [{"first": a, "second": b, "field": "in_time", **pair(rows, groups, a, b)} for a, b in pairs]
    part = {probe: [n for n in groups["only"] if bool(blocks[n]["probe"]) is probe and rows[n, "none"]["in_time"]] for probe in (False, True)}
    held = {probe: sum(not rows[n, "place"]["in_time"] for n in v) for probe, v in part.items()}
    out["main"].append({"without_probe": held[False], "of_without": len(part[False]), "with_probe": held[True], "of_with": len(part[True]),
                        "p": fisher(held[False], len(part[False]) - held[False], held[True], len(part[True]) - held[True])})
    for i, p in holm({i: c["p"] for i, c in enumerate(out["main"])}).items():
        out["main"][i]["p_holm"] = p
    out["inside"] = []                                     # by_phase против двух неполных описаний по группам и по probe
    for second, g, probe in product(("by_phase_hidden", "by_phase3"), sorted(g for g in groups if groups[g]), (False, True)):
        won = Counter((rows[n, "by_phase"]["in_time"], rows[n, second]["in_time"], rows[n, "none"]["in_time"]) for n in groups[g] if bool(blocks[n]["probe"]) is probe)
        out["inside"].append({"second": second, "group": g, "probe": probe, "blocks": sum(won.values()), "less": sum(c for (a, b, _), c in won.items() if a < b), "more": sum(c for (a, b, _), c in won.items() if a > b),
                              "idle": sum(c for (_, b, o), c in won.items() if b == o)})
    out["beside"] = [{"first": a, "second": b, "field": f, **pair(rows, groups, a, b, f)} for a, b in (("by_phase", "by_outlet"), ("by_phase", "by_phase3"), *pairs, *((r, "none") for r in rules if r not in ("none", "place")))
                     for f in ("in_time", "in_end", "late")]
    later = {(n, r): r in needed[n] for n in good for r in ("address", "place")}      # прежнее значение понадобилось после отправки
    same = {"C1": [(n, "address+path+key") for n in good if not needs[n] & set(OLD)], "C2": [(n, "address") for n in good if "address" not in needs[n]],
            "C3": [(n, "place") for n in good if "place" not in needs[n]], "C4": [k for k in later if not later[k]],
            "C4_needed": [k for k in later if not later[k] and k[1] in needs[k[0]]], **{f"C4_{r}": [k for k in later if not later[k] and k[1] == r] for r in ("address", "place")}}
    out["same"] = {}
    for name, keys in same.items():
        other = [n for n, r in keys if rows[n, r]["in_time"] != rows[n, "none"]["in_time"]]
        bound = upper(len(other), len(keys))
        out["same"][name] = {"pairs": len(keys), "different": len(other), "upper95": bound, "same": bound <= SHARE, "blocks": other}
    out["used"] = {r: {"blocks": len(take), "none": sum(rows[n, "none"]["in_time"] for n in take), "changed": sum(rows[n, r]["in_time"] for n in take)}
                   for r in ("address", "place") for take in [[n for n in good if later[n, r]]]}
    twins = [(rows[n, r], rows[n, rows[n, r]["action"]]) for n in good for r in rules if r.startswith("by_") or r == "lot" if rows[n, r]["action"] in rules]
    out["twins"] = {"pairs": len(twins), "different_in_time": sum(a["in_time"] != b["in_time"] for a, b in twins), "different_late": sum(a["late"] != b["late"] for a, b in twins),
                    "goal_shift_max_ms": max((abs(a["goal"] - b["goal"]) for a, b in twins if a["goal"] is not None and b["goal"] is not None), default=None)}
    ideal, shift, lag = {n: expected_actions(blocks[n], rules) for n in good}, [rows[n, r]["shift"] for n in good for r in rules], sorted(rows[n, r]["lag"] for n in good for r in rules)
    shift, count = sorted(x for x in shift if x is not None), {name: sum(rows[n, r][k] for n in good for r in rules) for name, k in (("same_in_time", "model"), ("same_in_end", "model_end"), ("same_late", "model_late"))}
    out["forecast"] = {"runs": out["runs"], **count, "same_action": sum(rows[n, r]["action"] == ideal[n][r] for n in good for r in rules), "model_confirmed": count["same_in_time"] >= 0.97 * out["runs"],
                       "goal_shift_ms": {"min": shift[0], "median": statistics.median(shift), "max": shift[-1]} if shift else None}
    out["worst_call_lag_ms"] = {"median": statistics.median(lag), "p99": lag[min(len(lag) - 1, int(0.99 * len(lag)))], "max": lag[-1]} if lag else None
    out["border"] = sum(rows[n, r]["border"] for n in good for r in rules)
    return out, good, groups


def flat(x, path=""):
    """Листья отчёта: путь -> значение; интервалы и перечни не разбираются."""
    if isinstance(x, dict) and x:
        return {k: v for key, value in x.items() for k, v in flat(value, f"{path}/{key}").items()}
    if isinstance(x, list) and any(isinstance(v, dict) for v in x):
        return {k: v for i, value in enumerate(x) for k, v in flat(value, f"{path}/{i}").items()}
    return {path: x}


def close(a, b):
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return bool(a) == bool(b) if isinstance(a, bool) or isinstance(b, bool) else math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-9)
    return a == b


def compare(t, plan, out, good, groups, rows, report):
    """Сверка с отчётом. Возвращает пути отчёта, которые этой программой не пересчитаны."""
    blocks, told = {b["number"]: b for b in plan["blocks"]}, flat(report)
    mine = flat({k: out[k] for k in ("planned_blocks", "blocks", "runs", "excluded", "conclusions", "attempts", "faults", "faults_by_policy", "inside", "same", "used", "twins", "worst_call_lag_ms", *(["forecast"] if report.get("forecast") else []))})
    mine.update({"/window_ms": WINDOW, "/part": plan.get("part"), "/commit": plan.get("commit"), "/decisions/total": out["runs"] * len(plan["rules"]), "/decisions/same": out["decisions_same"]})
    for r in plan["rules"]:
        n = len(good)
        sums = totals(rows, good, r)
        values = {**sums, "actions": out["policies"][r]["actions"], "share": sums["in_time"] / n, "end_share": sums["in_end"] / n, "late_per_run": sums["late"] / n, "any_late": sum(rows[b, r]["late"] > 0 for b in good) / n}
        for name in report["policies"][r]["by"]:
            values.setdefault("by", {})[name] = totals(rows, level(blocks, good, name), r)
        for key, field in (("share95", "in_time"), ("late95", "late")):
            values[key] = spread({g: [rows[b, r][field] for b in part] for g, part in groups.items()}, f"{r}-{field}")
        mine.update(flat(values, f"/policies/{r}"))
    known = {(c.get("first"), c.get("second"), c.get("field")): c for c in out["beside"] + out["main"]}
    for part in ("main", "beside"):
        t.ok("отчёт: состав сравнений", part == "beside" or len(report[part]) == 5, part)
        for i, c in enumerate(report[part]):
            found = known.get((c.get("first"), c.get("second"), c.get("field")))
            if t.ok("отчёт: состав сравнений", found is not None, f"{part} {i}"):
                mine.update({f"/{part}/{i}/{k}": v for k, v in found.items() if k in c})
    for path, value in told.items():
        if path not in mine:
            continue
        if path.endswith("95") and isinstance(value, list):              # розыгрыш свой: допуск четверть полуширины интервала и один блок
            low, high = mine[path]
            t.ok("отчёт: интервал в пределах розыгрыша", max(abs(low - value[0]), abs(high - value[1])) <= (high - low) / 8 + 1 / len(good) + 1e-9, f"{path}: отчёт {value}, пересчёт {[low, high]}")
        else:
            slack = 0.011 if path.startswith(("/forecast/goal_shift_ms", "/worst_call_lag_ms")) else 0.0     # предсказание и задержки записаны до сотых
            t.ok("отчёт: величина", close(value, mine[path]) or slack and abs(value - mine[path]) <= slack, f"{path}: отчёт {value}, пересчёт {mine[path]}")
    lost = sorted(set(mine) - set(told))
    t.ok("отчёт: полнота", not lost, f"в отчёте нет {lost[:5]}")
    return sorted(set(told) - set(mine))


def foresee(t, plan, forecast):
    """Предсказание, записанное до серии, против своей модели: цель и поздние записи при постоянных наборах, решения правил."""
    told = {b["block"]: b for b in forecast}
    t.ok("предсказание: блоки", sorted(told) == sorted(b["number"] for b in plan["blocks"]), "перечень блоков")
    for p in plan["blocks"]:
        if (b := told.get(p["number"])) is None:
            continue
        for action, goal in b["goal"].items():
            mine, late = model(p, kinds_of(action))
            t.ok("предсказание: цель и поздние записи", (mine is None) == (goal is None) and abs((mine or 0) - (goal or 0)) <= 0.011 and late == b["late"][action],
                 f"блок {p['number']} {action}: записано {goal} и {b['late'][action]}, пересчёт {mine} и {late}")
        t.ok("предсказание: решения", expected_actions(p, plan["rules"]) == b["actions"], f"блок {p['number']}")


def recount(plan, folder, report=None, forecast=None):
    t = Tally()
    t.ok("план: политики", tuple(plan["rules"]) == RULES, str(plan["rules"]))
    balance(t, plan["blocks"])
    rows, needed, counts = load(t, plan, folder)
    out, good, groups = summary(plan, rows, needed, counts)
    out["decisions_same"] = t.checked["решение правила"] - t.wrong["решение правила"]
    if forecast is not None:
        foresee(t, plan, forecast)
    if report is not None:
        out["not_compared"] = compare(t, plan, out, good, groups, rows, report)
    return t, out, rows


def main():
    args = sys.argv[1:]
    option = {}
    for name in ("--out", "--forecast"):
        if name in args:
            i = args.index(name)
            _, option[name] = args.pop(i), Path(args.pop(i))
    target, forecast = option.get("--out"), json.loads(option["--forecast"].read_text(encoding="utf-8")) if "--forecast" in option else None
    report = json.loads(Path(args[2]).read_text(encoding="utf-8")) if len(args) > 2 else None
    t, out, _ = recount(json.loads(Path(args[0]).read_text(encoding="utf-8")), args[1], report, forecast)
    for name, n in t.checked.items():
        print(f"{name:<48}{n:>9}  расхождений {t.wrong[name]}")
    for line in t.examples:
        print("РАСХОЖДЕНИЕ", line)
    for r, v in out["policies"].items():
        print(f"{r:<24}", *(f"{v[k][f]:>6}" for k in ("all", "group=only,probe=False", "group=only,probe=True", "group=mixed", "group=without") for f in ("blocks", "in_time")), "к концу", v["all"]["in_end"], "поздних", v["all"]["late"])
    for part in ("main", "inside", "same", "used", "twins", "forecast", "worst_call_lag_ms", "border", "excluded", "attempts", "faults"):
        for name, v in enumerate(out[part]) if part in ("main", "inside") else [("", out[part])] if part not in ("same", "used") else out[part].items():
            print(part, name, json.dumps(v, ensure_ascii=False))
    if report is not None:
        print("в отчёте не пересчитано:", out["not_compared"])
    print(f"сверено величин: {sum(t.checked.values())}, расхождений: {sum(t.wrong.values())}")
    if target:
        target.write_text(json.dumps({**out, "checked": dict(t.checked), "wrong": dict(t.wrong), "examples": t.examples}, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    raise SystemExit(bool(t.wrong))


if __name__ == "__main__":
    main()
