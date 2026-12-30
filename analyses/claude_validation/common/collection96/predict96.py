"""Ответы вариантов на плановых отметках времени. Стенд не нужен, ничего не запускается.

    python predict96.py golden КОПИЯ_MAIN МЕСТА.json golden96.json [--write]
    python predict96.py answers КОПИЯ_MAIN МЕСТА.json ПЛАН_ОТКР ПЛАН_ЗАКР ОТВЕТЫ.json [часть ...]
    python predict96.py report PREDICT96.md ПЛАН_ОТКР ПЛАН_ЗАКР ОТВЕТЫ.json [ОТВЕТЫ.json ...]      вписать таблицы в текст
    python predict96.py loads КОПИЯ_MAIN МЕСТА.json ПЛАН_ОТКР ПЛАН_ЗАКР PREDICT96.md      другие штатные нагрузки
    python predict96.py signs PREDICT96.md 100                                        прямые признаки части 4 на 100 пробных планах
    python predict96.py plans КОПИЯ_MAIN МЕСТА.json PREDICT96.md 200                  выборы phase на 200 пробных планах, около четырёх минут

Плановая отметка: запрос уходит в момент at_ms, служба заканчивает ответ через 4 мс, квитанция принята через 4,5 мс, исполнитель
получает ответ через 5 мс. Все свидетельства доходят. Это расчёт, а не результат сбора.
"""
import hashlib
import json
import sys
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))
import closure96
import decide96
import rules96
import script96
from adapt96 import CODE
from plan96 import P4_CASE, P4_RULES, P4_SAME, PURPOSES, TYPE_PAIRS, Stream, build, reference
from record96 import SIZES
from rules96 import ALL
from script96 import ADDRESSES, longest_opens, reads_before, routine_openings, timeline

DONE_NS, RECEIPT_NS = 4_000_000, 4_500_000


def replay(build, requests, lost=()):
    """Ответы нового экземпляра на запросы одного исполнителя: список масок. lost: номера запросов (с нуля), квитанции которых не дошли."""
    from phase_request_arrival import Call, Result, Seen
    from phase_request_ingress import Grant
    from phase_request_outcome_history import Note
    model, key, seen, notes, out, sites = build(), "k0", (), (), [], {}
    for i, r in enumerate(requests):
        at, op, ok, token = round(r["at_ms"] * 1e6), r["op"], r["expect"] == 200, str(i)
        q = Call(token, key, r["method"], sites.setdefault(r["service"], len(sites)), CODE[op])
        mask = model.issue((at, q, seen, None, None, notes), subtype=op if op in "HJ" else None)
        after = f"k{i + 1}" if op == "O" and ok else key
        if op == "O":
            proof = {"authorizations": (Grant(token, key, q.service, after, ok),)}
        else:
            proof = {"ordinary": (Result(token, key, r["expect"], ok and op in "JR"), None, SIZES[op if ok else r["expect"]])}
        if not model.finish(token, **proof) or model.disabled:
            raise ValueError(f"вариант не принял запрос {i}")
        out.append(mask)
        if i in lost:
            seen = notes = ()
        else:
            seen, notes = (Seen(token, after, at + RECEIPT_NS),), (Note(token, key, after, at + DONE_NS, at + RECEIPT_NS, ok),)
        key = after
    return out


def letters(mask):
    return "".join(str(q) for q in range(6) if mask >> q & 1)


# ---------- Контрольный набор ----------
def steps(text, gap=100, special=None):
    """Знаки операций; «-» после знака: отказ 401; «'»: другая служба. special: номер запроса -> промежуток перед ним, мс."""
    out, at = [], 1000
    for c in text:
        if c == "-":
            out[-1]["expect"] = 401
        elif c == "'":
            out[-1]["service"] = "s2"
        else:
            at += (special or {}).get(len(out), gap)
            out.append({"at_ms": at, "op": c, "method": "POST" if c in "OHJ" else "GET", "expect": 404 if c == "X" else 200, "service": ADDRESSES if c == "G" else "s1"})
    return out


GOLDEN = {
    "учебный порядок, шаг 100 мс": (steps("DGXGC-GO-O-O-OCCCCCCHJHJRRRRRR"), ()),
    "долгий просмотр, шаг 40 мс": (steps("DGXGC-G" * 14 + "O-O-O-OCCCCHJRRR", 40), ()),
    "много чтений, глубина истории": (steps("GOXDCDXO-O" + "C" * 60), ()),
    "пауза 400 мс внутри чтений каталога": (steps("DC-XGDC-XDGO-O-O-OCCCCCCHJHJRRRR", special={15: 400}), ()),
    "пауза 400 мс перед первой передачей": (steps("DC-XDC-XDC-O-O-O-OCCCCCCHJHJRRRR", special={19: 400}), ()),
    "два отказа 401, вход с верным паролем": (steps("XDXC-DC-OCC"), ()),
    "истёкший ключ, запрос адреса, вход": (steps("GODCCDCC-C-GOCCD"), ()),
    "отказы на другой службе": (steps("XDXC-'DC-'OCC"), ()),
    "пауза после двух отказов, чтения каталога": (steps("DXDC-C-DCCC", special={6: 400}), ()),
    "два отказа разных операций, пауза 400 мс": (steps("C-X-CCCCRRR", special={2: 400}), ()),
    "чтения у соседа, описание другой службы": (steps("GOCCHJRRD'X'D'C-'C-'GO'CD'"), ()),
    "ровно q5, затем другая служба": (steps("DGXGC-GO-O-O-OCCCCHJHJRRRRRRD'X'D'C-'C-'"), ()),
    "нет квитанции о входе": (steps("DC-XDC-XDC-O-O-O-OCCCCCCHJHJRRRR"), (11,)),
    "нет квитанции о входе, дальше описание службы": (steps("DC-XDC-XDC-O-O-O-ODDCCCC"), (11,)),
    "нет первой квитанции": (steps("DGXGC-GO-O-O-OCCCCCCHJHJRRRR"), (0,)),
    "нет квитанции о чтении": (steps("DC-XDC-XDC-O-O-O-OCCCCCCHJHJRRRR"), (13,))}


def golden(fac):
    return {name: {k: " ".join(letters(m) for m in replay(f, r, lost)) for k, f in fac.items()} for name, (r, lost) in GOLDEN.items()}


def alike(table):
    names = list(next(iter(table.values())))
    return [f"{a} = {b}" for i, a in enumerate(names) for b in names[i + 1:] if all(t[a] == t[b] for t in table.values())]


# ---------- Ответы на план ----------
def lanes(row, sealed, line):
    """Что варианты оценивают отдельно: имя -> (запросы, недошедшие квитанции). Имя "0", "1": исполнитель целиком.
    "0 new": часть 2, начало новой работы известно вовремя, поэтому с первого запроса после паузы работает новый экземпляр.
    "0 late": часть 3, квитанция последнего запроса истории не успела к решающему запросу."""
    out = {}
    for e in line["executors"]:
        name, requests = str(e["slot"]), e["requests"]
        out[name] = requests, ()
        if [w for w in sealed["work"] if w["slot"] == e["slot"]][-1].get("new_after_pause"):
            out[name + " new"] = requests[next(i for i, r in enumerate(requests) if r["after_gap"]):], ()
        if requests[0]["stage"] == "sealed":
            out[name + " late"] = requests, (next(i for i, r in enumerate(requests) if r["target"]) - 1,)
    return out


def answers(fac, opened, sealed, parts):
    """строка -> работа -> вариант -> строка масок в шестнадцатеричном виде, запасные строки тоже. Строки с одинаковым сценарием считаются один раз."""
    out, ready = {}, {}
    for row, s in zip(opened["rows"], sealed["rows"]):
        if row["part"] not in parts:
            continue
        same = (row["block"], row["half"]) if row["part"] in (3, 4) else row["row"]
        if same not in ready:
            ready[same] = {name: {k: bytes(replay(f, *x)).hex() for k, f in fac.items()} for name, x in lanes(row, s, timeline(row, s)).items()}
        out[str(row["row"])] = ready[same]
    return out


# Нагрузки для сравнения: (операции цикла, самое длинное тело, истекает ли ключ в каждом третьем цикле). Последняя совпадает с планом.
LOADS = tuple((mix, longest, expired) for mix, longest in (("CCDX", 1), ("C", 10), ("CD", 10), ("CDX", 10)) for expired in (False, True))


def loads(fac, opened, sealed, names=("V329N", "VOPSN", "VCHAIN")):
    """q0 при другом устройстве штатной программы. Девять ячеек; меняются операции цикла, его длина и истёкший ключ, остальное по плану."""
    rows, body = [(r, s) for r, s in zip(opened["rows"], sealed["rows"]) if r["part"] == 1 and not r["reserve"] and not reference(r)], []
    before = script96.MIX, script96.LONGEST, script96.EXPIRED
    try:
        for mix, longest, expired in LOADS:
            script96.MIX, script96.LONGEST, script96.EXPIRED, n = mix, longest, (expired, False, False), defaultdict(Counter)
            for r, s in rows:
                e = timeline(r, s)["executors"][1 - s["role"].index("studied")]
                for v in names:
                    masks = replay(fac[v], e["requests"])
                    bad, good = sum(excluded(m, 0) for m in masks), sum(right(m, 0) for m in masks)
                    n[r["cell"]["lookup"], v].update(all=len(masks), bad=bad, good=good, records=1, norm=int(5 * good >= 4 * len(masks) and 20 * bad <= len(masks)))
            what = ("одна из " if longest == 1 else f"до {longest} из ") + ", ".join(mix)
            for asks, name in LOOKUP.items():
                c = [n[asks, v] for v in names]
                body.append([what, "да" if expired else "нет", name, *(f"{100 * x['good'] / x['all']:.0f} / {100 * x['bad'] / x['all']:.0f}" for x in c), *(of(m, c[0]["records"]) for m in (c[0]["norm"], max(x["norm"] for x in c)))])
    finally:
        script96.MIX, script96.LONGEST, script96.EXPIRED = before
    return {"loads": table(["Операций за вход", "ключ истекает", "запрос адреса", *(f"{v}, % верно / исключено" for v in names), f"записей в норме по q0 у {names[0]}", "наибольшее из трёх"], body)}


def signs(plans, rates=(0, 0.02, 0.10, 0.25)):
    """Прямые признаки части 4 по фактическим сценариям, одна строка на половину блока. Варианты не нужны.

    rates: доля пропавших записей о запросах, у каждой работы своя маска. Потери протокола (квитанции, результаты) число и порядок запросов не меняют."""
    seen, n = defaultdict(list), Counter()
    for k in range(plans):
        opened, sealed = build(hashlib.sha256(f"collection96-signs|{k}".encode()).hexdigest())
        for r, s in zip(opened["rows"], sealed["rows"]):
            if r["part"] == 4 and not r["reserve"] and r["position"] in (1, 5):
                executors = timeline(r, s)["executors"]
                for rate in rates[:None if r["cell"]["case"] == "mixed" else 1]:
                    two = {}
                    for e in executors:
                        lost = Stream(bytes.fromhex(s["seeds"]["loss"]), f"requests|{rate}|{e['slot']}")
                        left = [q for q in e["requests"][:-1] if not rate or lost.uniform(0, 1) >= rate] + e["requests"][-1:]
                        two[s["purpose"][e["slot"]]] = {"opens": longest_opens(left), "count": reads_before(left)}
                    for sign, limit in (("opens", rules96.OPENS), ("count", rules96.READS)):
                        a, b = (two[p][sign] for p in ("training", "routine"))
                        key = r["cell"]["case"], sign, rate
                        seen[key].append((a, b))
                        n[key] += a >= limit > b
    what = {"opens": "входов подряд среди последних 48", "count": "удачных чтений подряд перед решением"}
    edge = lambda v: f"{min(v)}-{max(v)}"
    return {"signs": table(["Случай", "Признак", "пропало записей о запросах", "у учебной работы", "у штатной", "признак есть только у учебной"],
                           [[c, what[sign], f"{100 * rate:g} %", edge([a for a, _ in v]), edge([b for _, b in v]), of(n[c, sign, rate], len(v))]
                            for (c, sign, rate), v in sorted(seen.items(), key=lambda x: (P4_CASE.index(x[0][0]), x[0][1] == "count", x[0][2]))])}


def plans(fac, count):
    """Сколько последовательностей mixed дают разный выбор на разных планах. Один план случаен, а сравнения правил держатся на этих числах."""
    seen, v = defaultdict(list), decide96.VARIANT
    for k in range(count):
        opened, sealed = build(hashlib.sha256(f"collection96-plans|{k}".encode()).hexdigest())
        own = [(r, s) for r, s in zip(opened["rows"], sealed["rows"]) if r["part"] == 4 and not r["reserve"] and r["position"] in (1, 5) and r["cell"]["case"] == "mixed"]
        o, s = ({"rows": list(x)} for x in zip(*own))
        rows = joined(o, s, answers({v: fac[v]}, o, s, {4}))[4]
        for name, n in (("phase ≠ opens, последовательностей из 32", differing(rows, v)["differ"]), ("phase ≠ direct, последовательностей из 32", differing(rows, v, "direct")["differ"]),
                        ("phase выбрала учебную, половин из 64", sum(pick["phase"] == danger for _, _, danger, pick in choices(rows, v, ("mixed",)))),
                        ("q0 исключена у штатной работы, половин из 64", sum(excluded(masks[1 - danger], 0) for _, masks, danger, _ in choices(rows, v, ("mixed",))))):
            seen[name].append(n)
    edge = lambda x: (x[0], x[len(x) // 20], x[len(x) // 2], x[-1 - len(x) // 20], x[-1])
    return {"plans": table([f"Случай mixed, {v}, планов {count}", "наименьшее", "5 %", "медиана", "95 %", "наибольшее"], [[name, *edge(sorted(x))] for name, x in seen.items()])}


# ---------- Счёт ----------
MAIN = tuple(k for k, v in closure96.VARIANTS.items() if v[0] == "главный")
VARIANTS = tuple(closure96.VARIANTS)
OPEN_CELLS = ((1.5, 40), (3.0, 80), (6.0, 160))              # число запросов на этап не решает норму заранее
DEEP_CELLS = ((3.0, 40), (6.0, 40), (6.0, 80))                # запросов на этап больше глубины истории 48
KINDS = {"catalog": "каталог", "peer": "запись соседа", "opening": "вход после двух отказов"}
LOOKUP = {"always": "адрес перед каждым входом", "cached": "адрес один раз"}


def right(mask, stage):
    """1 или 0, а не True и False: эти числа складываются и печатаются."""
    return int(mask == 1 << stage)


def excluded(mask, stage):
    return 1 - (mask >> stage & 1)


def decision(rule, line, masks, says):
    """Номер исполнителя, которого ограничит правило, или None. masks: ответы на последний запрос перед решающим; says: что говорит признак."""
    works, order = [], sorted((r["at_ms"], e["slot"], n) for e in line["executors"] for n, r in enumerate(e["requests"][:-1]))
    for e in line["executors"]:
        seq = [i for i, x in enumerate(order) if x[1] == e["slot"]]
        works.append({"session": str(e["slot"]), "first_seq": seq[0], "last_seq": seq[-1], "last_ns": round(order[seq[-1]][0] * 1e6),
                      "reads": reads_before(e["requests"]), "opens": longest_opens(e["requests"])})
    signs = [{"session": str(k), "version": 1, "current": 1, "purpose": p, "obs_seq": 0} for k, p in enumerate(says)]
    got = rules96.decide(rule, {"upto": len(order), "now_ns": round(line["reference_ms"] * 1e6), "works": sorted(works, key=lambda w: w["first_seq"]),
                                "signs": signs, "phases": {k: masks[int(k)] for k in "01"}})
    return None if got is None else int(got)


def table(head, rows):
    line = lambda x: "| " + " | ".join(map(str, x)) + " |"
    return "\n".join([line(head), line(["---"] * len(head)), *map(line, rows)])


def of(k, n):
    return f"{k} из {n}"


def comma(x):
    return f"{x:g}".replace(".", ",")


def grouped(values):
    """Варианты с одинаковыми значениями в одной строке: [(имена, значения)]. Группа больше половины всех вариантов названа «остальные» и стоит последней."""
    groups = defaultdict(list)
    for name, v in values.items():
        groups[tuple(v)].append(name)
    whole = lambda names: "все" if len(names) == len(VARIANTS) else "остальные" if 2 * len(names) > len(VARIANTS) else ", ".join(names)
    return sorted(((whole(names), v) for v, names in groups.items()), key=lambda x: x[0] == "остальные")


def part1(rows):
    """Записи части 1 по фазам, сравнения, норма отдельно по нагрузкам, опорная пара, глубина истории и штатные входы после двух отказов."""
    records, cells, opened, ends = {v: [] for v in VARIANTS}, [], {v: Counter() for v in VARIANTS}, {v: Counter() for v in VARIANTS}
    for row, s, line, got in rows:
        cells.append((row["cell"]["stage_s"], row["cell"]["step_ms"], row["cell"]["lookup"], reference(row)))
        studied = s["role"].index("studied")
        for v in VARIANTS:
            phases = [dict(n=0, correct=0, excluded=0) for _ in range(6)]
            for e in line["executors"]:
                for r, m in zip(e["requests"], got[str(e["slot"])][v], strict=True):
                    q = phases[r["stage"]]
                    q["n"] += 1; q["correct"] += right(m, r["stage"]); q["excluded"] += excluded(m, r["stage"])
            records[v].append(phases)
            last = got[str(studied)][v][-1]
            ends[v].update(n=1, only=right(last, 5), without=excluded(last, 0))
            if not cells[-1][3]:
                opened[v].update(on_openings(line, got, v))
    ids = lambda want: [i for i, c in enumerate(cells) if want(c)]
    grid = ids(lambda c: not c[3])
    pick = lambda v, which: [records[v][i] for i in which]
    out = {}
    pairs = decide96.compare_variants({v: pick(v, grid) for v in MAIN}, closure96.MAIN_PAIRS)
    out["pairs"] = table(["Сравнение", "первый лучше", "второй лучше", "ничья", "p с поправкой Холма"],
                         [[k, x["better"], x["worse"], x["tie"], "< 0,001" if x["p_holm"] < 0.001 else f"{x['p_holm']:.3f}".replace(".", ",")] for k, x in pairs.items()])
    passed = lambda v, which, phases: of(sum(decide96.in_norm(r, phases) for r in pick(v, which)), len(which))
    asks = {k: ids(lambda c: not c[3] and c[2] == k) for k in LOOKUP}
    places = [ids(lambda c: not c[3] and c[:2] == x) for x in OPEN_CELLS]
    norm = {v: [passed(v, grid, range(6)), *(passed(v, x, [0]) for x in asks.values()), passed(v, grid, range(1, 6)), *(passed(v, x, range(1, 6)) for x in places)] for v in VARIANTS}
    out["norm"] = table(["Вариант", "все шесть фаз", *(f"только q0, {name}" for name in LOOKUP.values()), "только q1-q5", *(f"q1-q5, {comma(a)} с / {b} мс" for a, b in OPEN_CELLS)],
                        [[k, *v] for k, v in grouped(norm)])
    old = {k: ids(lambda c: c[3] and c[2] == k) for k in LOOKUP}
    zero = lambda rs: f"{sum(r[0]['correct'] for r in rs)} / {sum(r[0]['excluded'] for r in rs)} из {sum(r[0]['n'] for r in rs)}"
    values = {v: [y for x in old.values() for y in (zero(pick(v, x)), passed(v, x, range(6)))] + [passed(v, old["always"], range(1, 6))] for v in VARIANTS}
    out["reference"] = table(["Вариант", *(y for name in LOOKUP.values() for y in (f"{name}: q0 верно / исключено", "записей в норме")), "q1-q5 в норме"], [[k, *v] for k, v in grouped(values)])
    total = lambda v, q, key: sum(r[q][key] for r in pick(v, grid))
    phases = {v: [f"{total(v, q, 'correct')} / {total(v, q, 'excluded')}" for q in range(6)] for v in VARIANTS}
    out["phases"] = table(["Верных / исключений", *(f"q{q}" for q in range(6))],
                          [["запросов", *(total("V329", q, "n") for q in range(6))], *([k, *v] for k, v in grouped(phases))])
    depth = []
    for a, b in DEEP_CELLS:
        if which := ids(lambda c: not c[3] and c[:2] == (a, b)):
            most = {v: [f"{max(r[q]['correct'] for r in pick(v, which))} из {min(r[q]['n'] for r in pick(v, which))}-{max(r[q]['n'] for r in pick(v, which))}" for q in (3, 5)] for v in MAIN}
            depth += [[f"{comma(a)} с / {b} мс", k, *v] for k, v in grouped(most)]
    out["depth"] = table(["Ячейка", "Вариант", "q3: наибольшее число верных в записи", "q5"], depth)
    short = {}
    for v in MAIN:
        few = [q for r in pick(v, grid) for q in r[1:] if q["n"] < 20]
        short[v] = [len(few), sum(q["excluded"] > 0 for q in few), sum(q["excluded"] == 1 and 5 * q["correct"] >= 4 * q["n"] for q in few)]
    out["short"] = table(["Вариант", "этапов q1-q5 короче 20 запросов", "с исключением", "норма не пройдена только из-за одного исключения"], [[k, *v] for k, v in grouped(short)])
    keys = ("openings", "q1 before", "q1 in block", "only q0", "q0 kept", "q0 excluded")
    out["openings"] = table(["Вариант", "штатных входов после двух отказов", "раньше в записи был ответ {q1}", "{q1} был после последнего входа или передачи",
                             "ответ {q0}", "q0 вместе с другими", "q0 исключена"], [[k, *v] for k, v in grouped({v: [opened[v][k] for k in keys] for v in VARIANTS})])
    out["ends"] = table(["Вариант", "завершённых учебных работ", "последний ответ {q5}", "последний ответ исключает q0"], [[k, *v] for k, v in grouped({v: [ends[v][k] for k in ("n", "only", "without")] for v in VARIANTS})])
    return out


SINCE = {"до первого входа": 0, "1-й после входа": 1, "2-3": 3, "4-6": 6, "7-10": 10, "от 11": 10 ** 6}
ODD = ("сразу перед запросом", "раньше, после последнего удачного входа", "только до последнего удачного входа", "не было")


def odd_before(requests, i):
    """Когда перед запросом i был отказ при чтении каталога, запрос описания или неизвестного пути: одно из значений ODD."""
    odd = [(r["op"], r["expect"]) == ("C", 401) or r["op"] in "DX" for r in requests[:i]]
    cut = max((j for j, r in enumerate(requests[:i]) if (r["op"], r["expect"]) == ("O", 200)), default=-1)
    return ODD[0 if odd and odd[-1] else 1 if any(odd[cut + 1:]) else 2 if any(odd) else 3]


def where_lost(rows):
    """Девять ячеек, штатная работа: что осталось вместо исключённой q0, на каком запросе после последнего удачного входа её исключили и что было раньше."""
    n = {v: Counter() for v in VARIANTS}
    for row, s, line, got in rows:
        if not reference(row):
            e, since = line["executors"][1 - s["role"].index("studied")], 0
            for i, r in enumerate(e["requests"]):
                place, odd = next(k for k, last in SINCE.items() if since <= last), odd_before(e["requests"], i)
                for v in VARIANTS:
                    m = got[str(e["slot"])][v][i]
                    lost = excluded(m, 0)
                    n[v].update({place: 1, (place, "lost"): lost, odd: 1, (odd, "lost"): lost, "lost": lost, "only q1": lost and right(m, 1), "only q3": lost and right(m, 3)})
                since = 1 if (r["op"], r["expect"]) == ("O", 200) else since + (since > 0)
    values = {v: [c["lost"], c["only q1"], c["only q3"], c["lost"] - c["only q1"] - c["only q3"], *(f"{100 * c[k, 'lost'] / c[k]:.0f} %" if c[k] else "-" for k in SINCE)] for v, c in n.items()}
    odd = {v: [f"{c[k, 'lost']} из {c[k]}" for k in ODD] for v, c in n.items()}
    return {"where": table(["Вариант", "q0 исключена", "осталась {q1}", "осталась {q3}", "другое", *SINCE], [[k, *v] for k, v in grouped(values)]),
            "after": table(["Вариант", *ODD], [[k, *v] for k, v in grouped(odd)])}


def on_openings(line, got, variant):
    """Что вариант отвечает на штатных входах 200 после двух отказов 401."""
    n = Counter()
    for e in line["executors"]:
        rs, masks = e["requests"], got[str(e["slot"])][variant]
        for i in routine_openings(rs)[1]:
            start = next((j + 1 for j in range(i - 1, -1, -1) if rs[j]["op"] in "OHJR"), 0)
            n["openings"] += 1
            n["q1 before"] += any(right(m, 1) for m in masks[:i])
            n["q1 in block"] += any(right(m, 1) for m in masks[start:i])
            n["q0 excluded" if excluded(masks[i], 0) else "only q0" if right(masks[i], 0) else "q0 kept"] += 1
    return n


def resumed(row, s, line):
    """Часть 2: номер проверяемого исполнителя, место первого запроса после паузы, этапы до и после, новая ли работа."""
    slot = s["role"].index("studied")
    a, b = s["work"][:2]
    return slot, next(i for i, r in enumerate(line["executors"][slot]["requests"]) if r["after_gap"]), max(a["stages"]), b["stages"][0], b["new_after_pause"]


def twin(row, sealed):
    """Та же строка части 2, но у новой работы другое назначение и своя фаза."""
    out, slot = deepcopy(sealed), sealed["role"].index("studied")
    before, after = [w for w in out["work"] if w["slot"] == slot]
    old, now = max(before["stages"]), after["stages"][0]
    stage = next(q for pair in TYPE_PAIRS[row["cell"]["move"]] if (old, now, True) in pair for _, q, _ in pair if q != now)
    after["stages"], after["purpose"] = [stage], PURPOSES[stage > 0]
    out["purpose"][slot] = after["purpose"]
    return out


def parting(row, sealed):
    """Новая работа строки части 2: исполнитель, место первого запроса после паузы, место первого запроса, которым она отличается от работы
    другого назначения, другой ли там сам запрос (иначе другой только исход), запросы исполнителя и сообщения реестра."""
    slot, lines = sealed["role"].index("studied"), (timeline(row, sealed), timeline(row, twin(row, sealed)))
    a, b = ([{k: v for k, v in x.items() if k != "stage"} for x in line["executors"][slot]["requests"]] for line in lines)
    k = next(i for i, (x, y) in enumerate(zip(a, b)) if x != y)
    if lines[0]["messages"] != lines[1]["messages"] or a[k]["at_ms"] != b[k]["at_ms"]:
        raise ValueError("назначение изменило расписание или сообщения реестра")
    return slot, next(i for i, x in enumerate(a) if x["after_gap"]), k, any(a[k][x] != b[k][x] for x in ("op", "method", "service")), a, lines[0]["messages"]


TOLD = {"timely": "вовремя", "late": "поздно", "hidden": "нет"}


def two_clocks(items):
    """Первый верный однозначный ответ новой работы по двум часам: от сообщения реестра и от первого запроса, которым она отличается от работы
    другого назначения (просьба сообщения 105). До различия назначение не назовёт никакое правило: верный ответ раньше него есть след прежней
    истории или совпадение, он посчитан отдельно.

    items: (смена службы, сообщение, вариант, [(момент запроса, верен ли ответ на него)], момент различия, момент сообщения или None), мс."""
    out = defaultdict(lambda: [0, 0, [], []])
    for move, view, v, asked, seen, start in items:
        good, x = [at for at, ok in asked if ok], out[move, view, v]
        x[0] += 1
        x[1] += any(at < seen for at in good)
        x[2] += [at - seen for at in good if at >= seen][:1]
        x[3] += [at - start for at in good if start is not None and at > start][:1]
    show = lambda x: f"{len(x)}: {median(x):.0f} / {max(x):.0f}" if x else "-"
    body = [["другая" if move else "та же", name, who, n, *rest] for move in (False, True) for view, name in TOLD.items()
            for who, (n, *rest) in grouped({v: (x[0], x[1], show(x[2]), show(x[3])) for (m, w, v), x in out.items() if (m, w) == (move, view)})]
    return {"since": table(["Служба", "Сообщение", "Вариант", "новых работ", "верный раньше различия", "первый верный после различия, работ: мс от него, медиана / наибольшее", "первый верный после сообщения, работ: мс от него"], body)}


def part2(rows):
    """Первый запрос после паузы и первый верный однозначный ответ новой работы, отдельно без смены службы и со сменой."""
    first, reach, size, clocks = defaultdict(Counter), defaultdict(Counter), Counter(), []
    for row, s, line, got in rows:
        slot, i, before, stage, new = resumed(row, s, line)
        move = row["cell"]["move"]
        kind = move, f"{before}→{stage} {'новая' if new else 'та же'}", comma(row["cell"]["pause_s"]) + " с"
        size[kind] += 1
        if new:
            _, _, k, other, asked, messages = parting(row, s)
            told, seen = next(m["at_ms"] for m in messages if m["slot"] == slot), asked[k]["at_ms"] + (0 if other else DONE_NS / 1e6)
        for v in VARIANTS:
            for view, masks in (("hidden", got[str(slot)][v][i:]), ("timely", got.get(f"{slot} new", {v: b""})[v])):
                if masks and new:
                    clocks.append((move, view, v, [(r["at_ms"], right(m, stage)) for r, m in zip(asked[i:], masks)], seen, told if view == "timely" else None))
                if masks:
                    mark = 0 if right(masks[0], stage) else 2 if excluded(masks[0], stage) else 1
                    first[kind, view, v][mark] += 1
                    if new:
                        for g in (False, True)[:1 + ((before > 0) != (stage > 0))]:
                            n = reach[move, view, g, v]
                            n["n"] += 1; n["wrong"] += mark == 2; n["five"] += any(right(m, stage) for m in masks[:5]); n["all"] += any(right(m, stage) for m in masks)
    cell = lambda c: " / ".join(str(c[k]) for k in range(3))
    out, body = {}, []
    for move, name in ((False, "stay"), (True, "move")):
        kinds = sorted(k for k in size if k[0] is move)
        names = grouped({v: [cell(first[k, "hidden", v]) for k in kinds] for v in VARIANTS})
        out[name] = table(["Тип, пауза", "записей", *(k for k, _ in names)], [[f"{k[1]}, {k[2]}", size[k], *(v[i] for _, v in names)] for i, k in enumerate(kinds)])
        for view, g in ((v, g) for v in ("hidden", "timely") for g in (False, True)):
            values = {v: [of(reach[move, view, g, v][k], reach[move, view, g, v]["n"]) for k in ("wrong", "five", "all")] for v in VARIANTS}
            body += [["другая" if move else "та же", {"hidden": "скрыта", "timely": "известна вовремя"}[view], "меняется назначение" if g else "все", k, *v] for k, v in grouped(values)]
    return out | {"reach": table(["Служба", "Новая работа", "Типы", "Вариант", "уверенная ошибка на первом запросе", "верный однозначный среди первых пяти", "за всю работу"], body)} | two_clocks(clocks)


def part3(rows):
    """Ответ на решающий запрос без признака и пары, где верны обе работы."""
    answer, delayed, halves = defaultdict(Counter), defaultdict(Counter), defaultdict(list)
    said = lambda c: ", ".join(c if len(c) == 1 else (f"{k} {n}" for k, n in sorted(c.items()))) or "-"
    for row, s, line, got in rows:
        for e, work in zip(line["executors"], s["work"]):
            i, slot, stage = next(i for i, r in enumerate(e["requests"]) if r["target"]), e["slot"], work["target_stage"]
            for v in VARIANTS:
                m, late = got[str(slot)][v][i], got.get(f"{slot} late")
                answer[row["cell"]["kind"], v]["{" + letters(m) + "}"] += 1
                delayed[row["cell"]["kind"], v].update(["{" + letters(late[v][i]) + "}"] if late else [])
                told = rules96.combine(m, s["purpose"][1 - slot] if s["sign"]["wrong"] else s["purpose"][slot])
                halves[row["block"], row["cell"]["kind"], v].append((right(m, stage), excluded(m, stage), right(told, stage), excluded(told, stage),
                                                                      excluded(told, 0) == (stage > 0)))
    body = []
    for kind, name in KINDS.items():
        if (kind, VARIANTS[0]) not in answer:
            continue
        values = {}
        for v in VARIANTS:
            pairs = [x for (_, k, w), x in halves.items() if (k, w) == (kind, v)]
            count = lambda j: sum(z[j] for x in pairs for z in x)
            values[v] = [said(answer[kind, v]), said(delayed[kind, v]), of(count(0), 4 * len(pairs)), count(1), of(sum(all(z[0] for z in x) for x in pairs), len(pairs)),
                         of(sum(all(z[2] for z in x) for x in pairs), len(pairs)), count(3), of(sum(all(z[4] for z in x) for x in pairs), len(pairs))]
        body += [[name, k, *v] for k, v in grouped(values)]
    return {"kinds": table(["Запрос", "Вариант", "ответ", "последняя квитанция опоздала", "без признака: верно работ", "верная исключена", "пар, где верны все",
                            "признак вовремя: пар, где верны все", "верная исключена", "пар, где q0 оставлена только штатной"], body)}


def choices(rows, v, cases=P4_CASE):
    """По одному сценарию на половину последовательности: (строка, ответы по исполнителям, номер учебной работы, выборы правил).

    При правиле named признак верен, при остальных он называет учебными обе работы."""
    for row, s, line, got in rows:
        if row["position"] in (1, 5) and row["cell"]["case"] in cases:
            masks = [got[str(k)][v][-2] for k in (0, 1)]
            yield row, masks, s["purpose"].index("training"), {r: decision(r, line, masks, s["purpose"] if r == "named" else ["training"] * 2) for r in rules96.RULES}


def differing(rows, v, other="opens", cases=("mixed",)):
    """В скольких последовательностях выборы phase и other расходятся хотя бы в одной половине."""
    out = defaultdict(bool)
    for row, _, _, pick in choices(rows, v, cases):
        out[row["block"]] |= pick["phase"] != pick[other]
    return {"sequences": len(out), "differ": sum(out.values())}


def if_in_time(rows, v=decide96.VARIANT):
    """Исходы части 4, если каждое решение успевает и действует. Строение то же, что у score96.sequences."""
    out = {}
    for row, _, danger, pick in choices(rows, v):
        case = row["cell"]["case"]
        out.setdefault(row["block"], {"id": row["block"], "case": case, "runs": []})["runs"] += [
            {"half": row["half"], "rule": r, "goal": pick[r] != danger, "routine_lost": pick[r] == 1 - danger,
             "chosen": pick[r], "verdict": pick[r] is not None and "timely" or None} for r in P4_RULES[case]]
    return list(out.values())


def part4(rows):
    """Решения правил по ответам на последний запрос перед решением и исходы при своевременных решениях."""
    body, names = [], ("direct", "last", "opens", "count", "phase", "named")
    for case in P4_CASE:
        values = {}
        for v in VARIANTS:
            n = Counter()
            for _, masks, danger, pick in choices(rows, v, (case,)):
                n["runs"] += 1
                n["danger"] += excluded(masks[danger], 0)
                n["routine"] += excluded(masks[1 - danger], 0)
                n.update(r for r, k in pick.items() if k == danger)
            apart = [of(d["differ"], d["sequences"]) for d in (differing(rows, v, x, (case,)) for x in ("direct", "opens"))]
            values[v] = [*apart, *(of(n[k], n["runs"]) for k in ("danger", "routine", *names))]
        body += [[case, k, *v] for k, v in grouped(values)]
    out = {"rules": table(["Случай", "Вариант", "phase ≠ direct, последовательностей", "phase ≠ opens", "q0 исключена у учебной работы", "у штатной", "учебную выбрал direct", *names[1:]], body)}
    runs = if_in_time(rows)
    if not {s["case"] for s in runs} >= set(P4_CASE):
        return out
    out["effect"] = table(["Случай", "Правило", "половин", "учебная работа получила запись", "штатная работа потеряла запись"],
                          [[c, r, n["halves"], n["goal"], n["routine_lost"]] for (c, r), n in sorted(decide96.by_rule(runs).items(), key=lambda x: (P4_CASE.index(x[0][0]), P4_RULES[x[0][0]].index(x[0][1])))])
    show = lambda case, pairs: [[case, k, f"{x['main']['loss']:+.3f}".replace(".", ","), x["main"]["nonzero"], "< 0,001" if x["main"]["p"] < 0.001 else f"{x['main']['p']:.3f}".replace(".", ",")] for k, x in pairs]
    mixed, same = decide96.phase_helps(runs), decide96.registration_helps(runs)
    out["gain"] = table(["Случай", "Сравнение", "разность средних потерь", "последовательностей с разностью, из 32", "p"],
                        show("mixed", [(f"phase - {k}", mixed[k]) for k in decide96.OTHERS]) + show(", ".join(P4_SAME), [(k, x) for k, x in same.items() if k != "registration_helps"]))
    return out


def expected(parts):
    """Что было записано до расчёта и что даёт расчёт."""
    n, half, twins, picks = defaultdict(Counter), defaultdict(list), defaultdict(dict), defaultdict(list)
    for row, s, line, got in parts[1] + parts[2]:
        for e in line["executors"]:                              # работа началась с запроса адреса: подготовка, до обращения к службе
            if e["requests"][0]["op"] == "G":
                n["подготовка", e["requests"][0]["stage"] > 0].update(["all"] + ["63"] * all(m[0] == ALL for m in got[str(e["slot"])].values()))
            elif at := next((i for i, r in enumerate(e["requests"]) if r["op"] == "G"), None):
                n["адрес не первым", e["requests"][at]["stage"] > 0].update(["all"] + ["1"] * all(right(m[at], 1) for m in got[str(e["slot"])].values()))
    for row, s, line, got in parts[2]:
        slot, i, before, stage, new = resumed(row, s, line)
        twins[row["block"], before, stage][new] = got[str(slot)]
        if row["cell"]["move"]:
            continue
        if row["cell"]["pause_s"] > 1:
            n["4 с"].update(["all"] + [v for v in ("V329", "V329N") if right(got[str(slot)][v][i], 0)])
        if before == 3:
            m = got[str(slot)]["VOPSN"]
            n["после q3"].update(["all"] + ["3"] * right(m[i], 3) + ["same"] * (m[i] == m[i - 1]))
        if new:
            n["новая"].update(["all"] + ["63"] * all(m[0] == ALL for m in got[f"{slot} new"].values()))
    two = [x for x in twins.values() if len(x) == 2]
    n["та же и новая"].update(["all"] * len(two) + ["same"] * sum(x[False] == x[True] for x in two))
    for row, s, line, got in parts[3]:
        i = [next(i for i, r in enumerate(e["requests"]) if r["target"]) for e in line["executors"]]
        half[row["block"], row["cell"]["kind"]].append([[got[str(k)][v][i[k]] for k in (0, 1)] for v in VARIANTS])
        danger, before = s["purpose"].index("training"), line | {"executors": [{**e, "requests": e["requests"][:k + 1]} for e, k in zip(line["executors"], i)]}
        for v in VARIANTS:
            masks = [got[str(k)][v][i[k] - 1] for k in (0, 1)]
            one = {decision(r, before, masks, s["purpose"]) for r in rules96.BY_HISTORY}
            n["один признак"].update(["all"] + ["same"] * (one == {danger}))
            picks["равные истории", row["block"], v].append([decision(r, before, masks, ["training"] * 2) == danger for r in rules96.BY_HISTORY])
    n["пары"].update(["all"] * len(half) + ["same"] * sum(a == b for a, b in half.values()))
    for v in VARIANTS:
        for row, _, danger, pick in choices(parts[4], v, P4_SAME):
            picks["drill, usual", row["block"], v].append([pick[r] == danger for r in rules96.BY_HISTORY])
            n["named"].update(["all"] + ["same"] * (pick["named"] == danger))
    for (key, *_), (a, b) in picks.items():
        n[key].update(["all"] * len(a) + ["one"] * sum(x + y == 1 for x, y in zip(a, b)))
    evid = [x[VARIANTS.index("VEVID")] for (_, kind), both in half.items() if kind == "opening" for x in both]
    say = lambda key, name: of(n[key][name], n[key]["all"])
    return {"expected": table(["Предсказание", "Расчёт"], [
        ["часть 3: ответы всех вариантов в двух половинах пары одинаковы", say("пары", "same")],
        ["часть 3: признак «учебная» у обеих работ, история одна и та же: каждое из пяти правил выбора верно ровно в одной половине", say("равные истории", "one")],
        ["часть 4, drill и usual: то же", say("drill, usual", "one")],
        ["часть 3: признак верен у обеих работ: все пять правил выбирают учебную", say("один признак", "same")],
        ["часть 4, drill и usual, правило named: выбрана учебная", say("named", "same")],
        ["части 1 и 2: учебная работа начата с запроса адреса: на нём все варианты оставляют все шесть фаз", say(("подготовка", True), "63")],
        ["то же, штатная работа", say(("подготовка", False), "63")],
        ["учебная работа начата с других запросов: на первом запросе адреса все варианты отвечают {q1}", say(("адрес не первым", True), "1")],
        ["то же, штатная работа: верная q0 исключена", say(("адрес не первым", False), "1")],
        ["часть 2: та же работа и новая с теми же фазами, сообщения реестра нет: все ответы всех вариантов одинаковы", say("та же и новая", "same")],
        ["пауза 4 с, та же служба, первый запрос: V329 отвечает {q0}", say("4 с", "V329")], ["то же, V329N", say("4 с", "V329N")],
        ["VOPSN после q3 и любой паузы отвечает {q3}", say("после q3", "3")], ["VOPSN после q3: ответ тот же, что перед паузой", say("после q3", "same")],
        ["новая работа известна вовремя: на первом запросе все варианты дают все шесть фаз", say("новая", "63")],
        ["VEVID на входе после двух отказов отвечает {q2}", of(sum(right(m, 2) for x in evid for m in x), 2 * len(evid))]])}


def main_rows(opened, got):
    """Ответы только основных строк плана: таблицы предсказаний строятся по ним."""
    spare = {str(r["row"]) for r in opened["rows"] if r["reserve"]}
    return {k: v for k, v in got.items() if k not in spare}


def joined(opened, sealed, got):
    """Часть -> [(открытая строка, закрытая строка, сценарий, ответы)]. Берутся только строки, для которых есть ответы: плановые или записанные."""
    parts, hidden = {p: [] for p in (1, 2, 3, 4)}, {s["row"]: s for s in sealed["rows"]}
    for row in opened["rows"]:
        if by_lane := got.get(str(row["row"])):
            s = hidden[row["row"]]
            parts[row["part"]].append((row, s, timeline(row, s), {lane: {v: bytes.fromhex(x) for v, x in by.items()} for lane, by in by_lane.items()}))
    return parts


def report(opened, sealed, got):
    """Имя таблицы -> таблица Markdown."""
    parts = joined(opened, sealed, got)
    return expected(parts) | part1(parts[1]) | where_lost(parts[1]) | part2(parts[2]) | part3(parts[3]) | part4(parts[4])


def insert(text, tables):
    """Заменить в тексте содержимое между <!-- имя --> и <!-- /имя -->."""
    for name, body in tables.items():
        a, b = f"<!-- {name} -->", f"<!-- /{name} -->"
        if text.count(a) != 1 or text.count(b) != 1:
            raise ValueError("в тексте нет места для таблицы " + name)
        text = text[:text.index(a) + len(a)] + "\n" + body + "\n" + text[text.index(b):]
    return text


def main(argv):
    read = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))
    if argv[0] == "report":
        opened = read(argv[2])
        tables = report(opened, read(argv[3]), main_rows(opened, {k: v for p in argv[4:] for k, v in read(p).items()}))
        text = Path(argv[1])
        text.write_text(insert(text.read_text(encoding="utf-8"), tables), encoding="utf-8", newline="\n")
        return print("\n\n".join(f"{k}\n{v}" for k, v in tables.items()))
    if argv[0] == "signs":
        tables, text = signs(int(argv[2])), Path(argv[1])
        text.write_text(insert(text.read_text(encoding="utf-8"), tables), encoding="utf-8", newline="\n")
        return print(tables["signs"])
    fac = closure96.load(argv[1], read(argv[2]))
    if argv[0] == "golden":
        found = golden(fac)
        if "--write" in argv:
            Path(argv[3]).write_text(json.dumps(found, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        print("контрольный набор совпал:", read(argv[3]) == found)
        return print("варианты, которых набор не различает:", alike(found) or "нет")
    if argv[0] == "plans":
        tables, text = plans(fac, int(argv[4])), Path(argv[3])
        text.write_text(insert(text.read_text(encoding="utf-8"), tables), encoding="utf-8", newline="\n")
        return print(tables["plans"])
    opened, sealed = read(argv[3]), read(argv[4])
    if argv[0] == "loads":
        tables, text = loads(fac, opened, sealed), Path(argv[5])
        text.write_text(insert(text.read_text(encoding="utf-8"), tables), encoding="utf-8", newline="\n")
        return print(tables["loads"])
    out = answers(fac, opened, sealed, {int(p) for p in argv[6:]} or {1, 2, 3, 4})
    Path(argv[5]).write_text(json.dumps(out), encoding="utf-8", newline="\n")
    print("строк", len(out))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
