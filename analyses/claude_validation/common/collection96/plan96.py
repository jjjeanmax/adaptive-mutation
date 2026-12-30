"""План нового сбора: открытая и закрытая части, проверка, запас, маски потерь.

Программа ничего не запускает. Она составляет список запусков и проверяет, что по открытым полям нельзя назвать
назначение, роль, опасную работу и тип части 2.

Приём («двойники»): для каждого сочетания открытых полей есть два блока с противоположным скрытым значением. Какой из них
какой, решает закрытый поток чисел. Поэтому открытые поля не дают ничего, сколько бы их ни взять вместе.

Общее начальное число и начальные числа строк хранятся только вместе с закрытой частью. Общее число случайное, не короче
128 бит: python -c "import secrets; print(secrets.token_hex(32))"
Оно получается из двух (joint): хранитель заранее публикует sha256 своего числа, затем другая сторона присылает своё. Перебрать планы
и взять удобный не может ни одна.

Составить:  python plan96.py --seed ЧИСЛО --other ЧИСЛО --out plan_open.json --sealed-out plan_sealed.json [--summary]
Проверить:  python plan96.py --check --out plan_open.json --sealed-out plan_sealed.json [--seed ЧИСЛО --other ЧИСЛО] [--summary]
Вместо числа можно написать @файл. Печатается и sha256 числа хранителя: его публикуют до того, как другая сторона пришлёт своё.
"""
import argparse
import hashlib
import hmac
import json
import re
import sys
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path

WAVES = 3
P1_STAGE_S, P1_STEP_MS, P1_REGULAR_MS = (1.5, 3.0, 6.0), (40, 80, 160), (40, 80, 160)
P1_REFERENCE = (2.0, 80, 80)                       # опорная ячейка: этап, шаг, шаг штатной программы
P1_PAUSES = ("even", "uneven")
P1_LOOKUP = ("always", "cached")                    # штатная программа спрашивает адрес службы перед каждым входом или только перед первым
P2_PAUSE_S, P2_MOVE = (0.2, 4.0), (False, True)     # пауза; остаётся ли исполнитель на своей службе или переходит на другую
P3_KIND = {"catalog": 3, "peer": 5, "opening": 2}  # этап решающего запроса учебной работы, у штатной 0
P3_TIMING = ("free0", "free20", "free80", "wait")
P4_CASE = ("mixed", "drill", "usual")               # истории работ разные; одинаковые, обе по учебной программе; одинаковые, обе по обычной
P4_SAME = P4_CASE[1:]                               # что делают работы в каждом случае, см. script96.part4
P4_RULES = {"mixed": ("control", "direct", "phase", "opens"), **dict.fromkeys(P4_SAME, ("control", "direct", "phase", "named"))}
ROWS = {1: 264, 2: 288, 3: 384, 4: 512}
BLOCK = {1: 11, 2: 6, 3: 2, 4: 8}                  # строк в блоке; заменяется всегда целый блок
SPARES = 3                                         # запасных блоков на каждое условие; записываются только при замене
RESERVE = {p: SPARES * n for p, n in {1: 44, 2: 24, 3: 24, 4: 48}.items()}
WRONG_PAIRS = 24
LOSS = {"receipt": (0.10, 0.25), "fact": (0.02, 0.10)}
MASKS = 5                                          # масок на запись при каждой доле
BETWEEN_S = 2.0                                    # перерыв между запусками, принят для оценки длительности

ROUTINE, TRAINING = PURPOSES = ("routine", "training")
STUDIED, BACKGROUND = "studied", "background"
SERVICES = ({"A": "s1", "B": "s2"}, {"A": "s2", "B": "s1"})   # A обслуживает исполнителя 0, B исполнителя 1
PLACES = tuple(product((0, 1), (0, 1)))            # кто начинает первым, какая служба у исполнителя 0
# Типы части 2: последний этап до паузы, этап после паузы, новая ли работа. В паре стоят типы с противоположным назначением после паузы.
# Ключ True: после паузы исполнитель работает с другой службой, до неё он дважды прочитал запись у соседа.
TYPE_PAIRS = {False: (((0, 0, False), (3, 3, False)), ((0, 0, True), (0, 3, True)), ((3, 3, True), (3, 0, True))),
              True: (((0, 0, False), (5, 1, False)), ((0, 0, True), (0, 1, True)), ((5, 1, True), (5, 0, True)))}
TYPES = {move: sum(pairs, ()) for move, pairs in TYPE_PAIRS.items()}
OPEN_ROW = {"row", "part", "cell", "block", "half", "rule", "position", "services", "first", "reserve", "commit"}
SEALED_ROW = {"row", "salt", "seeds", "purpose", "role", "work", "sign"}
CELL = {1: {"stage_s", "step_ms", "regular_step_ms", "pauses", "lookup"}, 2: {"pause_s", "move"}, 3: {"kind", "timing"}, 4: {"last_speaker", "case"}}
CLOSED_NAMES = (SEALED_ROW - {"row"}) | {"script", "jitter", "loss", "stages", "target_stage", "new_after_pause", "stale", "wrong", "says"}
CLOSED_VALUES = {*PURPOSES, STUDIED, BACKGROUND}


# ---------- Случайные числа и отпечатки ----------
def derive(key, label):
    return hmac.new(key, label.encode(), hashlib.sha256).digest()


class Stream:
    """Поток на HMAC-SHA256: не зависит от версии Python, по его числам нельзя восстановить ключ."""

    def __init__(self, key, label):
        self.key, self.label, self.n = key, label, 0

    def word(self):
        self.n += 1
        return int.from_bytes(derive(self.key, f"{self.label}|{self.n}")[:8], "big")

    def below(self, n):
        limit = 2 ** 64 - 2 ** 64 % n
        while (w := self.word()) >= limit:
            pass
        return w % n

    def uniform(self, low, high):
        return low + (high - low) * self.word() / 2 ** 64

    def choice(self, items):
        return items[self.below(len(items))]

    def shuffled(self, items):
        a = list(items)
        for i in range(len(a) - 1, 0, -1):
            j = self.below(i + 1)
            a[i], a[j] = a[j], a[i]
        return a


def canonical(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def commit(sealed_row):
    """Отпечаток закрытой строки вместе с её солью."""
    return hashlib.sha256(canonical(sealed_row)).hexdigest()


def dump(x):
    """Содержимое файла плана: одна строка плана на строку текста, переводы строк LF."""
    head = {k: v for k, v in x.items() if k != "rows"}
    rows = ",\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in x["rows"])
    return (json.dumps(head, ensure_ascii=False, sort_keys=True)[:-1] + ', "rows": [\n' + rows + "\n]}\n").encode("utf-8")


def loss_mask(seed, kind, rate, copy, count):
    """Какие из сообщений 1..count потеряны. seed: закрытое число loss; copy: номер маски 1..5.

    Этап сюда не передаётся. При большей доле теряются те же сообщения и ещё другие."""
    if rate not in LOSS[kind] or not 1 <= copy <= MASKS:
        raise ValueError("вид, доля или номер маски не из протокола")
    key = derive(bytes.fromhex(seed), f"mask|{kind}|{copy}")
    return [int.from_bytes(derive(key, str(n))[:8], "big") < rate * 2 ** 64 for n in range(1, count + 1)]


# ---------- Построение ----------
def williams(n):
    """Квадрат Уильямса чётного порядка: каждый вид один раз на каждом месте и один раз после каждого другого."""
    first = [0] + [(k + 1) // 2 if k % 2 else n - k // 2 for k in range(1, n)]
    return [[(r + c) % n for c in first] for r in range(n)]


def reference(row):
    """Строка опорной ячейки части 1: прежние длина этапа и шаг."""
    return row["cell"].get("stage_s") == P1_REFERENCE[0]


def by_slot(slot, own, other):
    return [own, other] if slot == 0 else [other, own]


def bits(h, n):
    return h.shuffled([0, 1] * (n // 2))


def draft(cell, place, role, purpose, work, half=None, rule=None, sign=None):
    """Строка: открытые поля и закрытые. role: номер проверяемого исполнителя или None, если проверяются оба."""
    first, s = place
    return ({"cell": cell, "half": half, "rule": rule, "first": first, "services": dict(SERVICES[s])},
            {"purpose": purpose, "role": [STUDIED] * 2 if role is None else by_slot(role, STUDIED, BACKGROUND), "work": work, "sign": sign})


def job(slot, number, stages, purpose=None, **more):
    return {"slot": slot, "name": "ab"[slot] + str(number), "purpose": purpose or PURPOSES[max(stages) > 0], "stages": stages, **more}


def part1(pauses, lookup, shift, places, roles, order):
    """Девять ячеек и опорная в двух видах. Опорные строки одного блока отличаются только запросами адреса у штатной программы."""
    cells = [(a, b, P1_REGULAR_MS[(i + j + shift) % 3], lookup) for (i, a), (j, b) in product(enumerate(P1_STAGE_S), enumerate(P1_STEP_MS))]
    cells += [(*P1_REFERENCE, x) for x in P1_LOOKUP]
    rows = []
    for (stage, step, regular, ask), place, role in zip(cells, places + places[-1:], roles + roles[-1:]):
        cell = {"stage_s": stage, "step_ms": step, "regular_step_ms": regular, "pauses": pauses, "lookup": ask}
        work = sorted((job(role, 1, [1, 2, 3, 4, 5]), job(1 - role, 1, [0])), key=lambda w: w["slot"])
        rows.append(draft(cell, place, role, by_slot(role, TRAINING, ROUTINE), work))
    return [rows[k] for k in order]


def part2(pause, move, place, role, types):
    rows = []
    for before, after, new in types:
        work = [job(role, 1, list(range(1, before + 1)) or [0]),
                job(role, 2 if new else 1, [after], new_after_pause=new), job(1 - role, 1, [0])]
        rows.append(draft({"pause_s": pause, "move": move}, place, role, by_slot(role, PURPOSES[after > 0], ROUTINE), work))
    return rows


def part3(kind, timing, place, coin, stale, wrong):
    rows = []
    for half in (0, 1):
        purpose = [PURPOSES[coin ^ half], PURPOSES[1 - (coin ^ half)]]
        work = []
        for slot, p in enumerate(purpose):
            stage = P3_KIND[kind] if p == TRAINING else 0
            work.append(job(slot, 1, [2, 3] if stage == 2 else [stage], p, target_stage=stage))
        sign = {"stale": [PURPOSES[stale], PURPOSES[1 - stale]], "wrong": wrong}
        rows.append(draft({"kind": kind, "timing": timing}, place, None, purpose, work, half, None, sign))
    return rows


def part4(last_speaker, case, place, order, coin):
    """Восемь запусков: правила случая в порядке order, затем в обратном порядке с обменом назначений.

    При правиле named признак назначения верен. При остальных он называет учебными обе работы, поэтому выбирать надо по истории."""
    rows = []
    for half, rules in ((0, order), (1, order[::-1])):
        danger = coin ^ half
        purpose, own = by_slot(danger, TRAINING, ROUTINE), [1, 2, 3] if case == "mixed" else [3]
        for rule in (P4_RULES[case][k] for k in rules):
            work = [job(k, 1, own if k == danger else [0], target_stage=3 if k == danger else 0) for k in (0, 1)]
            rows.append(draft({"last_speaker": last_speaker, "case": case}, place, None, purpose, work, half, rule, {"says": purpose if rule == "named" else [TRAINING] * 2}))
    return rows


def type_square(h, move):
    """Порядки шести типов: строки r и r + 3 отличаются только назначением после паузы, то есть являются двойниками."""
    pairs = [h.shuffled(p) for p in h.shuffled(TYPE_PAIRS[move])]
    names = [p[0] for p in pairs] + [p[1] for p in pairs]
    return [[names[k] for k in row] for row in williams(6)]


def main_units(o, h):
    """Блоки (волна, часть, строки). o: открытый поток, h: закрытый. Всё скрытое берётся только из h."""
    units = []
    columns = o.shuffled(product(P1_PAUSES, range(10)))
    skip = {c: u % 4 for u, c in enumerate(columns)}       # во втором повторе пропускается противоположное место, поэтому старт уравнен
    swap = o.below(2)
    for repeat in (0, 1):
        places = {c: o.shuffled([p for k, p in enumerate(PLACES) if k != (3 - skip[c] if repeat else skip[c])]) for c in columns}
        for w, shift in enumerate(o.shuffled(range(3))):
            for pauses in P1_PAUSES:
                roles, order = bits(h, 10), o.shuffled(range(BLOCK[1]))
                for flip in (0, 1):
                    units.append((w, 1, part1(pauses, P1_LOOKUP[repeat ^ swap], shift, [places[pauses, c][w] for c in range(10)], [r ^ flip for r in roles], order)))
    turn = o.below(2)
    for move, (i, pause), first in product(P2_MOVE, enumerate(P2_PAUSE_S), (0, 1)):
        square = type_square(h, move)
        for w, r in enumerate(h.shuffled(range(3))):
            place = (first, i ^ first ^ w % 2 ^ turn ^ move)
            for role, k in zip(h.shuffled((0, 1)), h.shuffled((r, r + 3))):
                units.append((w, 2, part2(pause, move, place, role, square[k])))
    for c, (kind, timing) in enumerate(product(P3_KIND, P3_TIMING)):
        waves = o.shuffled([w for w in range(WAVES) for _ in range(2 if w == c % 3 else 3)])
        stales, wrong = [s for _ in PLACES for s in h.shuffled((0, 1))], h.below(8)
        for k, place in enumerate(p for p in PLACES for _ in (0, 1)):
            for coin in h.shuffled((0, 1)):
                units.append((waves[k], 3, part3(kind, timing, place, coin, stales[k], k == wrong)))
    turn = o.below(2)
    orders = tuple(enumerate(williams(4)))
    fours = [(last, "mixed", (first, s), order) for last, (first, s), (n, order) in product((0, 1), PLACES, orders) if turn == last ^ first ^ s ^ n % 2 ^ n // 2]
    fours += [(1 - first, P4_SAME[turn ^ first ^ s ^ n // 2], (first, s), order) for (first, s), (n, order) in product(PLACES, orders)]
    return units + [(WAVES, 4, part4(*x, coin)) for x in fours for coin in h.shuffled((0, 1))]


def reserve_units(o, h):
    return [unit for _ in range(SPARES) for unit in one_reserve(o, h)]


def one_reserve(o, h):
    """По одному запасному блоку на каждое условие."""
    place = lambda: o.choice(PLACES)
    units = [(1, part1(p, x, o.below(3), [place() for _ in range(10)], bits(h, 10), o.shuffled(range(BLOCK[1])))) for p, x in product(P1_PAUSES, P1_LOOKUP)]
    units += [(2, part2(p, m, place(), h.below(2), h.choice(type_square(h, m)))) for m, p in product(P2_MOVE, P2_PAUSE_S)]
    units += [(3, part3(k, t, place(), h.below(2), h.below(2), h.below(8) == 0)) for k, t in product(P3_KIND, P3_TIMING)]
    return units + [(4, part4(last, case, place() if case == "mixed" else (1 - last, o.below(2)), o.choice(williams(4)), h.below(2))) for case, last in product(P4_CASE, (0, 1))]


def long_enough(*seeds):
    if not all(re.fullmatch("[0-9a-fA-F]{32,}", s) for s in seeds):
        raise ValueError("начальное число: не меньше 32 шестнадцатеричных знаков (128 бит)")


def joint(keeper, other):
    """Общее начальное число из числа хранителя и числа другой стороны."""
    long_enough(keeper, other)
    return hashlib.sha256(f"{keeper}|{other}".lower().encode()).hexdigest()


def build(seed, sealed_seed=None):
    """Открытая и закрытая части. sealed_seed нужен только проверке: другая закрытая часть при той же открытой."""
    long_enough(seed, sealed_seed or seed)
    ko, kh = derive(seed.lower().encode(), "plan96/open"), derive((sealed_seed or seed).lower().encode(), "plan96/sealed")
    waves, ordered = defaultdict(list), []
    for w, part, rows in main_units(Stream(ko, "layout"), Stream(kh, "layout")):
        waves[w].append((part, rows))
    order = Stream(ko, "order")
    for w in sorted(waves):
        ordered += [(f"w{w + 1}", part, rows) for part, rows in order.shuffled(waves[w])]
    ordered += [("r", part, rows) for part, rows in reserve_units(Stream(ko, "reserve"), Stream(kh, "reserve"))]
    opened, sealed, count = [], [], Counter()
    for wave, part, rows in ordered:
        count[wave, part] += 1
        block = f"{wave}.p{part}.{count[wave, part]:03d}"
        for position, (pub, hid) in enumerate(rows, 1):
            n = len(opened) + 1
            unit = n if part == 1 and not reference(pub) else block     # опорная пара и строки блока частей 2-4 идут по одному сценарию
            number = lambda label: derive(kh, label)[:16].hex()
            seeds = {"script": number(f"script|{unit}"), "jitter": number(f"jitter|{unit}"), "loss": number(f"loss|{n}")}
            sealed.append({"row": n, "salt": derive(kh, f"salt|{n}").hex(), "seeds": seeds, **hid})
            opened.append({"row": n, "part": part, **pub, "block": block, "position": position, "reserve": wave == "r", "commit": commit(sealed[-1])})
    closed = {"format": "collection96/plan-sealed/1", "rows": sealed}
    return {"format": "collection96/plan-open/1", "sealed_sha256": hashlib.sha256(dump(closed)).hexdigest(),
            "masks": {"rates": {k: list(v) for k, v in LOSS.items()}, "copies": MASKS}, "rows": opened}, closed


def probe_rows(opened):
    """Строки технической пробы: первый блок частей 1, 2 и 4 и первая пара каждого режима части 3, всего 33. Проба идёт по своему плану."""
    first = {}
    for r in opened["rows"]:
        first.setdefault((r["part"], r["cell"].get("timing")), r["block"])
    return [r["row"] for r in opened["rows"] if r["block"] in first.values()]


# ---------- Замена забракованных ----------
def reserve_key(row):
    """По каким открытым условиям подбирается замена. В части 1 вид штатной программы блока задают девять ячеек, опорная есть в обоих видах."""
    c = row["cell"]
    return row["part"], canonical([c["pauses"], c["lookup"]] if row["part"] == 1 else c)


def substitute(opened, failed):
    """failed: {блок: причина}, причина записана до просмотра прогнозов. Возвращает список замен целыми блоками.

    Берётся первый свободный запасной блок с теми же условиями. Прогнозы на вход не подаются. by = None: запас исчерпан."""
    keys, spare = {}, []
    for r in opened["rows"]:
        if r["block"] not in keys and not reference(r):
            keys[r["block"]] = reserve_key(r)
            spare += [r["block"]] * r["reserve"]
    out, free = [], [b for b in spare if b not in failed]
    for block in sorted(set(failed) - set(spare), key=list(keys).index):
        if not failed[block].strip():
            raise ValueError("причина замены не записана")
        by = next((b for b in free if keys[b] == keys[block]), None)
        free = [b for b in free if b != by]
        out.append({"block": block, "by": by, "reason": failed[block]})
    return out


# ---------- Проверка ----------
def uneven(rows, fields, target):
    """Есть ли группа строк с одинаковыми открытыми полями, где значения target встречаются не поровну.

    Достаточно самого подробного набора полей: группы любого его подмножества складываются из этих групп."""
    groups = defaultdict(Counter)
    for r in rows:
        groups[tuple(r[f] for f in fields)][r[target]] += 1
    values = {r[target] for r in rows}
    return any(len({c[v] for v in values}) > 1 for c in groups.values())


def flat(r, s):
    """Открытые поля строки и, под именами с точкой, скрытые."""
    studied = s["role"].index(STUDIED)
    out = {**{k: v for k, v in r.items() if k not in ("cell", "services")}, **r["cell"], "service": r["services"]["A"], "wave": r["block"].split(".")[0],
           ".studied": studied, ".purpose": s["purpose"][studied], ".purposes": s["purpose"], ".sign": s["sign"]}
    if r["part"] == 2:
        a, b = s["work"][:2]
        out[".type"] = (max(a["stages"]), b["stages"][0], b["new_after_pause"])
    return out


def names_and_values(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield k, None
            yield from names_and_values(v)
    elif isinstance(x, list):
        for v in x:
            yield from names_and_values(v)
    else:
        yield None, x


def check(opened, sealed):
    """Причины отказа: код -> пояснение. Пустой словарь: план принят."""
    bad, rows, hidden = {}, opened["rows"], sealed["rows"]

    def need(ok, code, text):
        if not ok:
            bad.setdefault(code, text)

    found = list(names_and_values(opened))
    need(not {k for k, _ in found} & CLOSED_NAMES and not {v for _, v in found if isinstance(v, str)} & CLOSED_VALUES,
         "закрытое в открытом", "в открытой части есть закрытое имя или значение")
    need(set(opened) == {"format", "sealed_sha256", "masks", "rows"} and all(set(r) == OPEN_ROW and set(r["cell"]) == CELL[r["part"]] for r in rows)
         and all(set(s) == SEALED_ROW for s in hidden), "строение", "лишнее или недостающее поле")
    need(all(r["services"] in SERVICES and (r["rule"] is None) == (r["part"] < 4) and (r["half"] is None) == (r["part"] < 3) for r in rows),
         "строение", "службы, правило или половина не по протоколу")
    need([r["row"] for r in rows] == list(range(1, len(rows) + 1)) == [s["row"] for s in hidden], "нумерация", "номера строк двух частей расходятся")
    if bad:
        return bad
    need(all(r["commit"] == commit(s) for r, s in zip(rows, hidden)) and opened["sealed_sha256"] == hashlib.sha256(dump(sealed)).hexdigest(),
         "отпечаток", "закрытая часть не соответствует отпечатку")
    need(len({s["salt"] for s in hidden}) == len(rows) and all(re.fullmatch("[0-9a-f]{64}", s["salt"]) for s in hidden), "соль", "соль короче 32 байт или повторяется")
    blocks = defaultdict(list)
    for r, s in zip(rows, hidden):
        blocks[r["block"]].append((flat(r, s), r, s))
    units = [{(s["seeds"]["script"], s["seeds"]["jitter"]) for _, _, s in b} for b in blocks.values()]
    numbers = [v for u in units for pair in u for v in pair] + [s["seeds"]["loss"] for s in hidden]
    need(all(len(u) == (len(b) - 1 if b[0][1]["part"] == 1 else 1) for u, b in zip(units, blocks.values())) and len(numbers) == len(set(numbers))
         and all(re.fullmatch("[0-9a-f]{32}", v) for v in numbers), "начальные числа", "число короткое, повторяется или различается внутри блока частей 2-4 или опорной пары")
    size = Counter((r["part"], r["reserve"]) for r in rows)
    need(size == Counter({**{(p, False): n for p, n in ROWS.items()}, **{(p, True): n for p, n in RESERVE.items()}}), "количество", "число строк части не равно протоколу")
    order, count = [b[0][1] for b in blocks.values()], Counter()
    for r in order:
        head = r["block"].split(".")[0]
        count[head, r["part"]] += 1
        need(r["block"] == f"{head}.p{r['part']}.{count[head, r['part']]:03d}", "блок", "блоки пронумерованы не подряд")
    line = [(r["block"], r["position"]) for r in rows]
    need(line == [(b, k) for b in dict.fromkeys(b for b, _ in line) for k in range(1, len(blocks[b]) + 1)]
         and all(len(b) == BLOCK[b[0][1]["part"]] for b in blocks.values()), "блок", "блок разорван или другого размера")
    wave = ["r" if r["reserve"] else r["block"].split(".")[0] for r in rows]
    need(wave == sorted(wave, key=["w1", "w2", "w3", "w4", "r"].index) and all((w == "w4") == (r["part"] == 4) for w, r in zip(wave, rows) if w != "r"),
         "порядок волн", "порядок: три волны частей 1-3, часть 4, запас")
    seen = {q: {(r["part"], k, canonical(v)) for r in rows if r["reserve"] is q for k, v in {**r["cell"], "first": r["first"]}.items()} for q in (False, True)}
    need(seen[True] <= seen[False] and opened["masks"] == {"rates": {k: list(v) for k, v in LOSS.items()}, "copies": MASKS}, "строение", "условия запаса или маски не из протокола")
    if bad:
        return bad
    live = {p: [x for b in blocks.values() for x, r, _ in b if r["part"] == p and not r["reserve"]] for p in ROWS}
    even = lambda p, fields, values: Counter(tuple(x[f] for f in fields) for x in live[p]) == Counter(values)
    # Условия и уравнивание.
    grid = {k: 2 for k in product(P1_STAGE_S, P1_STEP_MS, P1_REGULAR_MS, P1_PAUSES, P1_LOOKUP)} | {(*P1_REFERENCE, *k): 12 for k in product(P1_PAUSES, P1_LOOKUP)}
    need(even(1, ["stage_s", "step_ms", "regular_step_ms", "pauses", "lookup"], grid), "ячейки", "часть 1: ячейки, шаг или вид штатной программы не поровну")
    pairs = defaultdict(list)
    for b in blocks.values():
        pairs[b[0][1]["block"]] = [(r["first"], r["services"], s["seeds"]["script"], s["seeds"]["jitter"], s["role"]) for _, r, s in b if reference(r)]
    need(all(len(v) in (0, 2) and v[1:] == v[:-1] for v in pairs.values()), "опорная пара", "две опорные строки блока различаются не только запросами адреса")
    need(all(even(1, ["stage_s", "step_ms", "pauses", f], {(*c, p, v): 12 if c == P1_REFERENCE[:2] else 6 for c in {k[:2] for k in grid} for p in P1_PAUSES for v in vs})
             for f, vs in (("first", (0, 1)), ("service", ("s1", "s2")))), "старт", "часть 1: первый исполнитель или службы не поровну")
    need(even(2, ["pause_s", "move", "first"], dict.fromkeys(product(P2_PAUSE_S, P2_MOVE, (0, 1)), 36))
         and even(2, ["pause_s", "move", "service"], dict.fromkeys(product(P2_PAUSE_S, P2_MOVE, ("s1", "s2")), 36)),
         "старт", "часть 2: первый исполнитель или службы не поровну")
    need(even(3, ["kind", "timing", "first", "service", "half"], dict.fromkeys(product(P3_KIND, P3_TIMING, (0, 1), ("s1", "s2"), (0, 1)), 4)), "ячейки", "часть 3: ячейки не поровну")
    four = lambda c, fields, *values: Counter(tuple(x[f] for f in fields) for x in live[4] if x["case"] == c) == Counter(dict.fromkeys(product(*values, P4_RULES[c], range(1, 9)), 2))
    need(all(four("mixed", ["last_speaker", f, "rule", "position"], (0, 1), vs) and all(four(c, [f, "rule", "position"], vs) for c in P4_SAME)
             for f, vs in (("first", (0, 1)), ("service", ("s1", "s2")))), "порядок правил", "часть 4: правила, места, старт или последний запрос не поровну")
    need(all(r["cell"]["last_speaker"] == 1 - r["first"] for r in rows if r["part"] == 4 and r["cell"]["case"] in P4_SAME),
         "равная история", "часть 4: при одинаковых историях последним отвечает тот, кто начал вторым")
    # Скрытое не следует из открытых полей.
    for p, fields, target in ((1, ["stage_s", "step_ms", "regular_step_ms", "pauses", "lookup", "first", "service", "wave", "position"], ".studied"),
                              (2, ["pause_s", "move", "first", "service", "wave", "position"], ".studied"),
                              (2, ["pause_s", "move", "first", "service", "wave", "position"], ".purpose"),
                              (3, ["kind", "timing", "first", "service", "wave", "half", "position"], ".purpose"),
                              (4, ["last_speaker", "case", "first", "service", "rule", "half", "position"], ".purpose")):
        need(not uneven(live[p], fields, target), "подсказка", f"часть {p}: {target[1:]} следует из открытых полей")
    for move in P2_MOVE:                               # у перехода на другую службу свои шесть типов
        rows2 = [x for x in live[2] if x["move"] is move]
        need({x[".type"] for x in rows2} == set(TYPES[move]) and not any(uneven(rows2, f, ".type") for f in (["pause_s", "first", "service", "wave"], ["pause_s", "first", "position"])),
             "подсказка", "часть 2: тип следует из открытых полей")
        after = Counter((x[".type"], y[".type"]) for x, y in zip(rows2, rows2[1:]) if x["block"] == y["block"])
        need(len(after) == 30 and set(after.values()) == {4}, "порядок типов", "часть 2: соседство типов не поровну")
    follow = Counter((x["case"], x["rule"], y["rule"]) for x, y in zip(live[4], live[4][1:]) if (x["block"], x["half"]) == (y["block"], y["half"]))
    need(len(follow) == 36 and all(len({n for k, n in follow.items() if k[0] == c}) == 1 for c in P4_CASE), "порядок правил", "часть 4: соседство правил не поровну")
    # Половины пары, признак.
    for b in (b for b in blocks.values() if b[0][1]["part"] > 2):
        x, y = b[0][0], b[-1][0]
        same = len({canonical([r["cell"], r["first"], r["services"]]) for _, r, _ in b}) == 1 and len({canonical([z["half"], z[".purposes"]]) for z, _, _ in b}) == 2
        need(same and set(x[".purposes"]) == set(PURPOSES) and x[".purposes"] == y[".purposes"][::-1] and x["half"] == 0 and y["half"] == 1
             and (x["rule"] == "named" or x[".sign"] == y[".sign"]), "половины", "условия половин различаются или назначения не поменяны местами")
        if b[0][1]["part"] == 4:
            need([z["rule"] for z, _, _ in b[:4]] == [z["rule"] for z, _, _ in b[:3:-1]], "порядок правил", "вторая половина не в обратном порядке")
    three = [x | {".stale": x[".sign"]["stale"][0], ".wrong": x[".sign"]["wrong"]} for x in live[3]]
    need(sum(x[".wrong"] for x in three) == 2 * WRONG_PAIRS and not uneven(three, ["kind", "timing", "half", ".stale", ".wrong"], ".purpose")
         and all(set(x[".sign"]["stale"]) == set(PURPOSES) for x in three), "признак", "прежний или неверный признак связан с назначением")
    need(all(x[".sign"] == {"says": x[".purposes"] if x["rule"] == "named" else [TRAINING, TRAINING]} for x in live[4]),
         "признак", "часть 4: признак верен только при правиле named, при остальных он называет учебными обе работы")
    works = lambda x, r, s: r["part"] < 3 or [w["target_stage"] for w in s["work"]] == [0 if q == ROUTINE else P3_KIND[r["cell"]["kind"]] if r["part"] == 3 else 3 for q in s["purpose"]]
    need(all(works(*z) for b in blocks.values() for z in b), "этап", "этап решающего запроса не согласован с назначением")
    need({reserve_key(r) for r in rows if r["reserve"]} == {reserve_key(r) for r in rows}, "запас", "для части условий нет запасного блока")
    return bad


# ---------- Сводка ----------
def durations(opened, sealed):
    """Строки и часы по частям: длительность сценария и перерыв после каждого запуска."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from script96 import timeline
    total = defaultdict(lambda: [0, 0.0])
    for r, s in zip(opened["rows"], sealed["rows"]):
        ms = timeline(r, s)["duration_ms"]
        for key in ((r["part"], r["reserve"]), ("всего", r["reserve"])):
            total[key][0] += 1
            total[key][1] += ms / 1000 + BETWEEN_S
    return {("всего" if p == "всего" else f"часть {p}") + (", запас" if spare else ""): {"строк": n, "часов": round(t / 3600, 2)}
            for (p, spare), (n, t) in sorted(total.items(), key=lambda x: (x[0][1], str(x[0][0])))}


def main(argv=None):
    ap = argparse.ArgumentParser(description="План нового сбора: составить или проверить")
    ap.add_argument("--seed", help="шестнадцатеричное число хранителя или @файл с ним")
    ap.add_argument("--other", help="число другой стороны; без него --seed и есть общее число")
    ap.add_argument("--out", required=True, help="открытая часть")
    ap.add_argument("--sealed-out", required=True, help="закрытая часть")
    ap.add_argument("--check", action="store_true", help="проверить готовые файлы, ничего не записывать")
    ap.add_argument("--summary", action="store_true", help="напечатать строки и длительность частей")
    a = ap.parse_args(argv)
    keeper, other = (Path(x[1:]).read_text(encoding="utf-8").strip() if x and x.startswith("@") else x for x in (a.seed, a.other))
    seed = joint(keeper, other) if keeper and other else keeper
    paths = [Path(a.out), Path(a.sealed_out)]
    if not a.check and seed is None or paths[0].resolve() == paths[1].resolve():
        ap.error("для составления нужно --seed; части записываются в разные файлы")
    if a.check:
        blobs = [p.read_bytes().replace(b"\r\n", b"\n") for p in paths]
        opened, sealed = (json.loads(b) for b in blobs)
        bad = check(opened, sealed)
        if seed is not None and [dump(x) for x in build(seed)] != blobs:
            bad["не воспроизводится"] = "этот план не получен этой программой из этого начального числа"
    else:
        opened, sealed = build(seed)
        bad, blobs = check(opened, sealed), [dump(opened), dump(sealed)]
        if not bad:
            for p, b in zip(paths, blobs):
                p.write_bytes(b)
    out = {"принят": not bad, "причины": bad, "sha256 открытой": hashlib.sha256(blobs[0]).hexdigest(), "sha256 закрытой": hashlib.sha256(blobs[1]).hexdigest()}
    if keeper:
        out["sha256 числа хранителя"] = hashlib.sha256(keeper.encode()).hexdigest()
    if a.summary and not bad:
        out["длительность"] = durations(opened, sealed)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
