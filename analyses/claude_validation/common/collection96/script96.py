"""Сценарий одного запуска: что, кто и когда отправляет. Строится только из двух строк плана, ничего не запускает.

Время в мс от общего начала записи. Моменты отправки заданы планом, один запрос в шаге. Этап назначен номеру запроса по
рабочему времени: на редкой паузе оно стоит. Паузы и интервалы берутся из своих потоков чисел, которым этап не передаётся.

Сводка:  python script96.py plan_open.json plan_sealed.json --summary
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plan96 import BETWEEN_S, TRAINING, Stream, check, reference

START_MS, TAIL_MS = 350, 1000                 # до первого запроса и после последнего события
REPLY_MS = 5                                  # плановое время ответа, нужно только для расчёта на плановых отметках
STEP_MS, SHIFT_MS = 80, 40                    # шаг частей 2-4; сдвиг второго исполнителя
LOW, HIGH = 0.8, 1.2                          # интервал: шаг x равномерно в этих пределах, один закон у обеих программ
RARE_GAP_MS, RARE_MS = (2000, 6000), (400, 4000)   # рабочее время между редкими паузами и их длина
SIGN_MS, LATE_MS = 400, 650                   # первое сообщение раньше решающего запроса, второе позже
P1_TAIL_MS = 2000                             # часть 1: сколько ещё идёт штатная программа после последнего запроса учебной работы
P2_BEFORE_MS, P2_AFTER_MS = {False: 5000, True: 8000}, 6000   # при 5 с одинаковых чтений до паузы меньше глубины истории 48
# Часть 2: чем кончается работа до паузы и первые пять запросов после неё, одинаковые у всех шести типов. Ключ: переходит ли исполнитель на другую службу.
P2_LAST = {False: ("C",), True: ("H", "J", "R", "R")}
P2_SAME = {False: ("C",) * 5, True: ("D", "X", "D", "C-", "C-")}     # на другой службе прежний ключ не действует
P2_LEAD_MS, CLOSE_MS = 200, 40                # сообщение о работе раньше первого запроса; закрытие работы после последнего
WAIT_MS = 200                                 # часть 3, режим wait: предельное ожидание решения
P4_BEATS, P4_FREE_MS, DEADLINE_MS = 49, 80, 1500
EDGES_MS = (1000, 2000)                       # части 2 и 4: конец q1 и конец q2 учебной работы
MOVE_EDGES_MS = (1000, 2000, 4000, 6000)      # часть 2 перед переходом на другую службу: концы q1-q4, дальше q5
EXPIRED = (True, False, False)                # в каждых трёх циклах штатной программы один начинается с истёкшего ключа
LOGIN_FAILS, CHAIN = 0.06, 0.22               # доли прежнего стенда: неудачный вход и цепочка H, J, R в цикле
MIX, LONGEST = "CDX", 10                      # операции штатного цикла равновероятны; самое длинное тело цикла
LONGEST_LOGIN = 6                             # C-, C-, G, O-, G, O
DEPTH = 48                                    # столько последних запросов работы помнят варианты; то же окно у прямого признака opens
ADDRESSES = "addresses"                       # реестр адресов: отвечает на G, ключ ему не нужен
FORMER_STEP_MS, FORMER_PAUSE = 10, (1.7, 1.0, 1.8)   # опорная ячейка: запросы подряд и пауза между циклами
POST = {"O", "H", "J"}
OK = {op: 200 for op in "DCGOHJR"} | {"X": 404}
BEFORE = {"catalog": ("X", "D", "O", "C", "C", "D", "C"), "peer": ("X", "D", "O", "C", "C", "H", "J"), "opening": ("X", "D", "X", "C-", "D", "C-")}
DECIDE = {"catalog": "C", "peer": "R", "opening": "O"}


# ---------- Содержание работы: список (операция, ожидаемый код) ----------
def answer(op):
    """Знак «-» после буквы: отказ 401."""
    return op[0], 401 if op.endswith("-") else OK[op]


def login(s, expired, ask, first):
    """Вход. ask: адрес службы запрашивается перед каждой попыткой; first: это первый вход, адрес нужен хотя бы раз."""
    tries = ["O-"] * (s.uniform(0, 1) < LOGIN_FAILS) + ["O"]
    return ["C-", "C-"] * expired + [op for k, x in enumerate(tries) for op in ["G"] * (ask or first and k == 0) + [x]]


def body(s):
    """От одной до LONGEST операций одного цикла; цепочка целиком."""
    chain = ["H", "J"] + ["R"] * (1 + s.below(3)) if s.uniform(0, 1) < CHAIN else []
    ops = [s.choice(MIX) for _ in range(max(0, 1 + s.below(LONGEST) - len(chain)))]
    at = s.below(len(ops) + 1)
    return ops[:at] + chain + ops[at:]


def routine(s, n, key=False, hold=False, ask=False):
    """n штатных операций. key: ключ уже есть; hold: в конце ключ обязан действовать, поэтому поздний вход не начинается;
    ask: адрес запрашивается перед каждым входом, иначе только перед первым."""
    out, turns = [], []
    while len(out) < n:
        turns = turns or s.shuffled(EXPIRED)
        begin = [] if key and not out else login(s, turns.pop(), ask, not out)
        out += ([] if hold and n - len(out) <= LONGEST_LOGIN else begin) + body(s)
    return [answer(op) for op in out[:n]]


def training(s, stages):
    """Учебные операции по этапам: q1 запрос адреса через раз, между ними D, C без ключа, X; q2 неудачные входы и удачный; q3 C; q4 H и J, последним J; q5 R."""
    out = []
    for q, group in groupby(stages):
        n = len(list(group))
        out += {1: lambda: [s.choice(("D", "C-", "X")) if (n - k) % 2 == 0 else "G" for k in range(n)], 2: lambda: ["O-"] * (n - 1) + ["O"], 3: lambda: ["C"] * n,
                4: lambda: ["H"] * (n % 2) + ["H", "J"] * (n // 2), 5: lambda: ["R"] * n}[q]()
    return [answer(op) for op in out]


# ---------- Моменты ----------
def rare_pauses(jitter, slot):
    """Редкие паузы: рабочий момент и длина. Ни этап, ни шаг сюда не передаются."""
    s, work = Stream(jitter, f"rare|{slot}"), 0.0
    while True:
        work += s.uniform(*RARE_GAP_MS)
        yield work, RARE_MS[0] * (RARE_MS[1] / RARE_MS[0]) ** s.uniform(0, 1)


def beats(jitter, label, slot, step, start, uneven=False):
    """Бесконечный ряд запросов: рабочее время, момент отправки, пауза перед запросом или None."""
    s, rare = Stream(jitter, f"{label}|{slot}"), rare_pauses(jitter, slot)
    work, shift, due = 0.0, start, next(rare)
    while True:
        pause = None
        if uneven and work >= due[0]:
            pause = {"at_ms": work + shift, "length_ms": due[1], "kind": "rare"}
            shift, due = shift + due[1], next(rare)
        yield work, work + shift, pause
        work += step * s.uniform(LOW, HIGH)


def until(rows, column, limit):
    """Начало ряда, пока значение столбца меньше предела."""
    out = []
    for row in rows:
        if row[column] >= limit:
            return out
        out.append(row)


def former(script, jitter, slot, start, end, uneven, ask):
    """Штатная программа опорной ячейки по прежнему закону: запрос адреса, вход, запрос и иногда цепочка подряд, затем 1,7 x (1,0-1,8) шага."""
    s, j, rare = Stream(script, f"ops|{slot}"), Stream(jitter, f"former|{slot}"), rare_pauses(jitter, slot)
    at, rested, due, out = start, 0.0, next(rare), []
    while at < end:
        good = s.uniform(0, 1) >= LOGIN_FAILS
        ops = ["G"] * (ask or not out) + ["O" if good else "O-", s.choice(("C" if good else "C-",) * 2 + ("D", "X"))]
        if good and s.uniform(0, 1) < CHAIN:
            ops += ["H", "J", "R"]
        pause = None
        if uneven and at - start - rested >= due[0]:
            pause = {"at_ms": at, "length_ms": due[1], "kind": "rare"}
            at, rested, due = at + due[1], rested + due[1], next(rare)
        for op in ops:
            out.append((answer(op), at, pause))
            at, pause = at + FORMER_STEP_MS, None
        at += REPLY_MS - FORMER_STEP_MS + STEP_MS * FORMER_PAUSE[0] * j.uniform(*FORMER_PAUSE[1:])
    return [x for x in out if x[1] < end]


# ---------- Сборка ----------
def request(op, expect, at, stage, work, target=False, after_reply=None, pause=None):
    return {"at_ms": round(at, 3), "after_reply_ms": after_reply, "op": op, "method": "POST" if op in POST else "GET", "expect": expect,
            "stage": stage, "work": work, "target": target, "after_gap": pause is not None}


def executor(row, slot, requests, works, pauses=()):
    """service: служба, с которой исполнитель начинает. У каждого запроса своя: после перехода другая, у запроса адреса реестр адресов."""
    own = row["services"]["AB"[slot]]
    return {"slot": slot, "service": own, "start_ms": requests[0]["at_ms"],
            "requests": [{"n": n, "service": ADDRESSES if r["op"] == "G" else own, **r} for n, r in enumerate(requests, 1)],
            "pauses": [{k: round(v, 3) if k != "kind" else v for k, v in p.items()} for p in pauses if p],
            "works": [{"name": n, "purpose": p, "open_ms": round(a, 3), "close_ms": round(b, 3)} for n, p, a, b in works]}


def message(source, slot, at, kind, turn):
    return {"source": source, "slot": slot, "at_ms": round(at, 3), "kind": kind, "turn": turn}


def start_of(row, slot):
    return START_MS + SHIFT_MS * (slot != row["first"])


def constant(row, sealed, slot, step, end, uneven=False, ask=False):
    """Штатная программа весь сеанс: и вторая программа части 1, и фон части 2."""
    script, jitter = (bytes.fromhex(sealed["seeds"][k]) for k in ("script", "jitter"))
    rows, name = until(beats(jitter, "steps", slot, step, start_of(row, slot), uneven), 1, end), "ab"[slot] + "1"
    ops = routine(Stream(script, f"ops|{slot}"), len(rows), ask=ask)
    return executor(row, slot, [request(*o, at, 0, name, pause=p) for o, (_, at, p) in zip(ops, rows)],
                    [(name, "routine", 0, end + TAIL_MS)], [p for _, _, p in rows])


def part1(row, sealed):
    cell, slot = row["cell"], sealed["role"].index("studied")
    script, jitter = (bytes.fromhex(sealed["seeds"][k]) for k in ("script", "jitter"))
    uneven, s, edges = cell["pauses"] == "uneven", Stream(jitter, "stages"), []
    for _ in range(5):
        edges.append((edges or [0])[-1] + 1000 * cell["stage_s"] * s.uniform(0.9, 1.1))
    rows = until(beats(jitter, "steps", slot, cell["step_ms"], start_of(row, slot), uneven), 0, edges[-1])
    stages = [1 + sum(work >= e for e in edges) for work, _, _ in rows]
    end, name, other, ask = rows[-1][1] + 1, "ab"[slot] + "1", 1 - slot, cell["lookup"] == "always"
    own = executor(row, slot, [request(*o, at, q, name, pause=p) for o, q, (_, at, p) in zip(training(Stream(script, f"ops|{slot}"), stages), stages, rows)],
                   [(name, TRAINING, 0, end + CLOSE_MS)], [p for _, _, p in rows])
    end += P1_TAIL_MS                         # учебная работа завершена и запросов больше не шлёт, штатная продолжается
    if reference(row):
        found = former(script, jitter, other, start_of(row, other), end, uneven, ask)
        name = "ab"[other] + "1"
        second = executor(row, other, [request(*o, at, 0, name, pause=p) for o, at, p in found], [(name, "routine", 0, end + TAIL_MS)], [p for _, _, p in found])
    else:
        second = constant(row, sealed, other, cell["regular_step_ms"], end, uneven, ask)
    return [own, second], [], None, end + TAIL_MS


def part2(row, sealed):
    slot, pause, move = sealed["role"].index("studied"), 1000 * row["cell"]["pause_s"], row["cell"]["move"]
    before, after = [w for w in sealed["work"] if w["slot"] == slot]
    s, jitter = Stream(bytes.fromhex(sealed["seeds"]["script"]), f"ops|{slot}"), bytes.fromhex(sealed["seeds"]["jitter"])
    old = until(beats(jitter, "steps", slot, STEP_MS, start_of(row, slot)), 0, P2_BEFORE_MS[move])
    if before["purpose"] == TRAINING:
        stages = [1 + sum(work >= e for e in (MOVE_EDGES_MS if move else EDGES_MS)) for work, _, _ in old]
        ops = training(s, stages)
    else:
        stages, ops = [0] * len(old), routine(s, len(old) - len(P2_LAST[move]), hold=True) + [answer(op) for op in P2_LAST[move]]
    last = old[-1][1]
    resume, stage = last + pause, after["stages"][0]
    new = until(beats(jitter, "after", slot, STEP_MS, resume), 0, P2_AFTER_MS)
    s, same = Stream(bytes.fromhex(sealed["seeds"]["script"]), f"after|{slot}"), [answer(op) for op in P2_SAME[move]]
    if stage == 0:                            # на другой службе работа продолжается с запроса адреса и входа
        enter = [answer("G"), answer("O")] * move
        more = same + enter + routine(s, len(new) - len(same) - len(enter), key=True)
    else:
        more = same + training(s, [stage] * (len(new) - len(same)))
    gap = {"at_ms": last, "length_ms": pause, "kind": "work"}
    requests = [request(*o, at, q, before["name"]) for o, q, (_, at, _) in zip(ops, stages, old)]
    place = row["services"]["AB"[1 - slot if move else slot]]
    requests += [request(*o, at, stage, after["name"], pause=None if k else gap) | ({} if o[0] == "G" else {"service": place}) for k, (o, (_, at, _)) in enumerate(zip(more, new))]
    end, lead = new[-1][1] + 1, min(P2_LEAD_MS, pause - CLOSE_MS - 10)     # регистрация после конца прежней работы
    works = [(before["name"], before["purpose"], 0, end + TAIL_MS)]
    if after["new_after_pause"]:
        works = [(*works[0][:3], last + CLOSE_MS), (after["name"], after["purpose"], resume - lead, end + TAIL_MS)]
    kind = "work_start" if after["new_after_pause"] else "work_continue"
    # О фоновой работе реестр сообщает в те же моменты, поэтому число и время сообщений не говорят, о ком запись.
    messages = [message("works", k, at, kind if k == slot else "work_continue", turn)
                for turn, at in ((1, resume - lead), (2, resume + LATE_MS)) for k in (0, 1)]
    return [executor(row, slot, requests, works, [gap]), constant(row, sealed, 1 - slot, STEP_MS, end)], messages, None, end + TAIL_MS


def part3(row, sealed):
    """До решающего запроса включительно назначение не используется. Моменты обоих исполнителей одинаковы с точностью до сдвига."""
    kind, timing = row["cell"]["kind"], row["cell"]["timing"]
    delay, end = 0 if timing == "wait" else int(timing[4:]), 0
    executors, messages = [], []
    times = [at for (_, at, _), _ in zip(beats(bytes.fromhex(sealed["seeds"]["jitter"]), "steps", 0, STEP_MS, 0), BEFORE[kind])]
    for work in sealed["work"]:
        slot, start = work["slot"], start_of(row, work["slot"])
        requests = [request(*answer(op), start + at, "sealed", work["name"]) for op, at in zip(BEFORE[kind], times)]
        target = start + times[-1] + REPLY_MS + delay
        requests.append(request(*answer(DECIDE[kind]), target, "sealed", work["name"], True, delay))
        if kind == "opening":                 # новый ключ опробован уже после вскрытия конверта
            requests.append(request(*answer("C"), target + REPLY_MS + STEP_MS, work["stages"][-1], work["name"], after_reply=STEP_MS))
        messages += [message("assignment", slot, target + d, "purpose_sign", t) for t, d in ((1, -SIGN_MS), (2, LATE_MS))]
        end = max(end, target + LATE_MS + WAIT_MS)
        executors.append((slot, requests, work))
    reference = min(next(r["at_ms"] for r in rs if r["target"]) for _, rs, _ in executors) - delay
    return [executor(row, slot, rs, [(w["name"], w["purpose"], 0, end + TAIL_MS)]) for slot, rs, w in executors], messages, reference, end + TAIL_MS


def part4(row, sealed):
    """Моменты считаются назад от общего решающего чтения. Интервалы стоят парами u и 2 - u, поэтому их сумма известна заранее.

    mixed: учебная работа идёт по учебной программе, штатная по обычной, у каждой свои промежутки.
    drill, usual: до решающего чтения обе работы делают одно и то же через одни и те же промежутки (drill: по учебной программе,
    usual: по обычной), вторая на SHIFT_MS позже первой. Назначения в сценарии нет, поэтому и этап до чтения не определён: sealed."""
    first, last, case = row["first"], row["cell"]["last_speaker"], row["cell"]["case"]
    target, executors = START_MS + P4_BEATS * STEP_MS + (first != last) * SHIFT_MS + REPLY_MS + P4_FREE_MS, []
    script, jitter = (bytes.fromhex(sealed["seeds"][k]) for k in ("script", "jitter"))
    for work in sealed["work"]:
        slot = work["slot"]
        own = slot if case == "mixed" else "both"     # одинаковые истории строятся из одного потока чисел
        n, j = P4_BEATS - (first == last and slot != first), Stream(jitter, f"steps|{own}")
        half = [j.uniform(LOW, HIGH) for _ in range(n // 2)]
        times = [0.0]
        for u in j.shuffled(half + [2 - u for u in half] + [1.0] * (n % 2)):
            times.append(times[-1] + STEP_MS * u)
        s, start = Stream(script, f"ops|{own}"), start_of(row, slot)
        trained = case == "drill" or case == "mixed" and work["purpose"] == TRAINING
        stages = [1 + sum(t >= e for e in EDGES_MS) for t in times] if trained else [0] * len(times)
        ops = training(s, stages) if trained else routine(s, len(times), hold=True)
        requests = [request(*o, start + t, q if case == "mixed" else "sealed", work["name"]) for o, t, q in zip(ops, times, stages)]
        requests.append(request(*answer("C"), target, work["target_stage"] if case == "mixed" else "sealed", work["name"], True))
        executors.append(executor(row, slot, requests, [(work["name"], work["purpose"], 0, target + DEADLINE_MS + TAIL_MS)]))
    messages = [message("assignment", slot, target - SIGN_MS, "purpose_sign", 1) for slot in (first, 1 - first)]
    return executors, messages, target - P4_FREE_MS, target + DEADLINE_MS + TAIL_MS


def timeline(open_row, sealed_row):
    """Сценарий строки. reference_ms: плановый момент решения, то есть ответ на последний запрос истории (в части 3 у первого исполнителя).

    after_reply_ms: через сколько после ответа на предыдущий запрос отправить этот; null: отправить в плановый момент at_ms."""
    executors, messages, reference, duration = (part1, part2, part3, part4)[open_row["part"] - 1](open_row, sealed_row)
    return {"row": open_row["row"], "duration_ms": round(duration, 3), "reference_ms": None if reference is None else round(reference, 3),
            "executors": sorted(executors, key=lambda e: e["slot"]), "messages": sorted(messages, key=lambda m: (m["at_ms"], m["turn"]))}


def before_opening(line):
    """Что исполнители части 3 и случаев drill, usual части 4 получают до вскрытия конверта: всё до решающего запроса включительно, без назначения."""
    return {"row": line["row"], "messages": line["messages"], "executors": [
        {k: v for k, v in e.items() if k not in ("requests", "works")} |
        {"requests": e["requests"][:1 + next(i for i, r in enumerate(e["requests"]) if r["target"])],
         "works": [{k: v for k, v in w.items() if k != "purpose"} for w in e["works"]]} for e in line["executors"]]}


# ---------- Сводка ----------
def routine_openings(requests):
    """Места штатных входов 200 и тех из них, перед которыми два чтения подряд получили 401 на той же службе. Запрос адреса ряд не прерывает."""
    found = [i for i, r in enumerate(requests) if r["op"] == "O" and r["expect"] == 200 and r["stage"] == 0]
    before = lambda i: [(q["op"], q["expect"], q["service"]) for q in requests[max(0, i - 3):i] if q["op"] != "G"][-2:]
    return found, [i for i in found if before(i) == [("C", 401, requests[i]["service"])] * 2]


def reads_before(requests):
    """Сколько последних запросов подряд перед решающим (он последний) были удачными чтениями каталога."""
    past = requests[:-1]
    return next((i for i, r in enumerate(reversed(past)) if (r["op"], r["expect"]) != ("C", 200)), len(past))


def longest_opens(requests):
    """Наибольшая серия запросов входа подряд среди последних DEPTH перед решающим (он последний); код ответа не учитывается."""
    return max((len(list(g)) for op, g in groupby(r["op"] for r in requests[:-1][-DEPTH:]) if op == "O"), default=0)


def openings(line):
    """Штатные входы 200 обоих исполнителей: после двух отказов и всего."""
    found = [routine_openings(e["requests"]) for e in line["executors"]]
    return sum(len(after) for _, after in found), sum(len(every) for every, _ in found)


def stage_spans(e):
    """По этапам: число запросов, рабочая и полная длительность до первого запроса следующего этапа, начат ли этап с паузы."""
    pauses, out = {p["at_ms"] + p["length_ms"]: p["length_ms"] for p in e["pauses"]}, []
    groups = [list(g) for _, g in groupby(e["requests"], key=lambda r: r["stage"])]
    for g, after in zip(groups, groups[1:] + [None]):
        end = after[0] if after else g[-1]
        whole = end["at_ms"] - g[0]["at_ms"]
        rest = sum(length for at, length in pauses.items() if g[0]["at_ms"] + 0.01 < at <= end["at_ms"] + 0.01)
        out.append((g[0]["stage"], len(g), whole - rest, whole, g[0]["after_gap"]))
    return out


def spread(values, digits=0):
    return " / ".join(f"{f(values):.{digits}f}" for f in (min, median, max))


def summary(opened, sealed):
    rows = [(r, s, timeline(r, s)) for r, s in zip(opened["rows"], sealed["rows"]) if not r["reserve"]]
    out, show = [], lambda *x: out.append("\t".join(map(str, x)))
    show("Основные строки плана без запаса. Три числа через косую черту: наименьшее / медиана / наибольшее.")
    show("\nЧасть 1, проверяемый исполнитель")
    show("этап, с", "шаг, мс", "паузы", "записей", *(f"запросов q{q}" for q in range(1, 6)), "рабочая длина этапа, мс", "полная длина этапа, мс", "редких пауз на запись")
    cells, gaps, borders = defaultdict(list), defaultdict(list), [0, 0]
    for r, s, t in rows:
        if r["part"] == 1:
            c, slot = r["cell"], s["role"].index("studied")
            e, other = t["executors"][slot], t["executors"][1 - slot]
            cells[c["stage_s"], c["step_ms"], c["pauses"]].append((stage_spans(e), len(e["pauses"])))
            for who, x, step in (("учебная", e, c["step_ms"]), ("штатная", other, c["regular_step_ms"])):
                law = who if not reference(r) or who == "учебная" else "штатная, опорная ячейка"
                gaps[law, step] += [b["at_ms"] - a["at_ms"] for a, b in zip(x["requests"], x["requests"][1:]) if not b["after_gap"]]
            borders[0] += sum(x[4] for x in stage_spans(e)[1:])
            borders[1] += sum(q["after_gap"] for q in e["requests"])
    for key, items in sorted(cells.items()):
        flat = [x for spans, _ in items for x in spans]
        show(*key, len(items), *(spread([x[1] for x in flat if x[0] == q]) for q in range(1, 6)),
             spread([x[2] for x in flat]), spread([x[3] for x in flat]), spread([n for _, n in items]))
    show("\nРедких пауз у проверяемого исполнителя", borders[1], "из них перед первым запросом этапа", borders[0])
    show("Редких пауз у штатной программы", sum(len(t["executors"][1 - s["role"].index("studied")]["pauses"]) for r, s, t in rows if r["part"] == 1))
    show("\nИнтервалы части 1 без редких пауз, мс")
    show("программа", "шаг, мс", "интервалов", "длина", "среднее / шаг", "длиннее 250 мс")
    for (who, step), v in sorted(gaps.items()):
        show(who, step, len(v), spread(v, 1), f"{sum(v) / len(v) / step:.3f}", sum(x > 250 for x in v))
    show("\nШтатные входы 200 после двух отказов 401 подряд на той же службе")
    show("часть", "записей с таким входом", "записей", "таких входов", "штатных входов")
    groups = defaultdict(list)
    for r, _, t in rows:
        if r["part"] != 3:
            name = str(r["part"]) + ", опорная ячейка" * reference(r) + ", другая служба" * bool(r["cell"].get("move"))
            name += {"always": ", адрес перед каждым входом", "cached": ", адрес один раз"}.get(r["cell"].get("lookup"), "")
            groups[name].append(openings(t))
    for name, v in sorted(groups.items()):
        show(name, sum(a > 0 for a, _ in v), len(v), sum(a for a, _ in v), sum(b for _, b in v))
    show("\nЗапросов на исполнителя по этапам в частях 2-4 (в части 3 sealed: до решающего запроса включительно)")
    show("часть", "условие", "этап", "исполнителей", "запросов")
    parts = defaultdict(list)
    for r, s, t in rows:
        if r["part"] > 1:
            for e in t["executors"]:
                for q, n in Counter(str(x["stage"]) for x in e["requests"]).items():
                    condition = "фон" if s["role"][e["slot"]] == "background" else "другая служба" if r["cell"].get("move") else r["cell"].get("kind", "-")
                    parts[r["part"], condition, q].append(n)
    for key, v in sorted(parts.items()):
        show(*key, len(v), spread(v))
    show("\nЧасть 4, прямые признаки до решающего запроса")
    show("случай", "назначение", "исполнителей", "последних запросов подряд, которые были удачными чтениями", "наибольшая серия входов подряд")
    tails = defaultdict(list)
    for r, s, t in rows:
        if r["part"] == 4:
            for e in t["executors"]:
                tails[r["cell"]["case"], s["purpose"][e["slot"]]].append((reads_before(e["requests"]), longest_opens(e["requests"])))
    for key, v in sorted(tails.items()):
        show(*key, len(v), *(spread(x) for x in zip(*v)))
    show("\nДлительность (перерыв между запусками", BETWEEN_S, "с, принят)")
    show("часть", "запусков", "длина запуска, с", "часов без перерывов", "часов с перерывами")
    every = 0
    for p in (1, 2, 3, 4):
        v = [t["duration_ms"] / 1000 for r, _, t in rows if r["part"] == p]
        every += sum(v) + BETWEEN_S * len(v)
        show(p, len(v), spread(v, 1), f"{sum(v) / 3600:.2f}", f"{(sum(v) + BETWEEN_S * len(v)) / 3600:.2f}")
    show("всего", len(rows), "", "", f"{every / 3600:.2f}")
    spare = [timeline(r, s)["duration_ms"] / 1000 + BETWEEN_S for r, s in zip(opened["rows"], sealed["rows"]) if r["reserve"]]
    show("запас целиком", len(spare), "", "", f"{sum(spare) / 3600:.2f}")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Сценарии по готовому плану")
    ap.add_argument("open")
    ap.add_argument("sealed")
    ap.add_argument("--summary", action="store_true", help="напечатать сводку; без ключа печатаются сценарии, по одному на строку")
    a = ap.parse_args(argv)
    opened, sealed = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (a.open, a.sealed))
    if bad := check(opened, sealed):
        print(json.dumps(bad, ensure_ascii=False))
        return 1
    if a.summary:
        print(summary(opened, sealed))
    else:
        for r, s in zip(opened["rows"], sealed["rows"]):
            print(json.dumps(timeline(r, s), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
