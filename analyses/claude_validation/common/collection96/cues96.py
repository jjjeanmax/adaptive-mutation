"""Проверка на подсказки в частях 3, 2 и 4. Делается сразу после вскрытия, до подсчёта ответов и исходов.

    python cues96.py ПАПКА_С_ЗАПИСЯМИ [ПАПКА ...]        в каждой папке файлы одной записи (см. record96.save); код возврата 3: тревога
    python cues96.py series ЧАСТЬ ДОБАВКА_МС ПЕРВАЯ СКОЛЬКО [plans]     чувствительность на искусственных записях: тревог на серию при пробной подсказке;
                                                       plans: у каждой серии свой план

Вопрос: можно ли до решающего запроса узнать назначение по тому, что видно без признака. Какой работе назначение досталось в первой
половине пары, решал случай; это обозначено словом «монета». Величина пары: (первый начавший - второй) в половине 0 минус то же в половине 1,
а также сумма двух работ и начало записи в половине 0 минус то же в половине 1. Если монету перевернуть, меняется только знак. План уравнял
монеты внутри каждого сочетания вида, режима, старта и службы, поэтому монеты переставляются внутри таких групп. Те же разности считаются
отдельно при каждом виде, режиме, старте и службе: иначе подсказка разного знака погасила бы сама себя. Поправка на число признаков:
наибольшая статистика. Порог тревоги p <= 0,01.

При тревоге: 1) причина и таблица публикуются; 2) пары части 3 в выводы не идут, в том числе с признаком вовремя; 3) часть 4 не
запускается; 4) порог не меняется, признаки не убираются, записи не выбрасываются; 5) исправленный стенд означает новый сбор с
новым планом. Без тревоги можно сказать только: по перечисленным признакам подсказка не найдена. Что проверка не видит, сказано в CUES96.md.

Часть 2, функция check_change: выдаёт ли себя смена работы до сообщения реестра, например более поздним стартом новой работы. Порог тот же.
При тревоге выводы о скрытой и поздно известной смене работы не делаются, причина и таблица публикуются.
Часть 4, функция check_same: случаи drill и usual, всё видимое контроллеру к моменту решения, пара: две половины блока, среднее по его четырём
правилам. При тревоге выводы об одинаковых историях не делаются.
"""
import hashlib
import json
import math
import random
import sys
from collections import defaultdict
from fractions import Fraction
from math import sumprod
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from decide96 import sign_test
from plan96 import P4_SAME, build
from record96 import MS, START_NS
from script96 import BEFORE, LATE_MS, P2_SAME, P4_BEATS, timeline

ALPHA, DRAWS, FOLDS = 0.01, 999, 4
DISCRETE = ("op", "method", "status", "size", "joined", "ok", "granted")
LANE = ("начало работы", "решающий запрос от начала", "последний промежуток", "наибольший промежуток", "наименьший промежуток", "разброс промежутков",
        "средняя задержка ответа", "наибольшая задержка ответа", "последняя задержка ответа", "от ответа до решающего запроса",
        "средняя задержка квитанции", "последняя задержка квитанции", "средняя задержка обслуживания", "средняя задержка смены ключа",
        "момент смены ключа у службы", "квитанций раньше ответа", "квитанций не успело", "приход признака", "доставка признака")
FEATURES = (*LANE, *(f"{x}, обе работы" for x in LANE), "начало записи", "номер строки плана")
CHANGE = ("промежуток через паузу", "средний промежуток после паузы", "наибольший промежуток после паузы", "первая задержка ответа", "средняя задержка ответа",
          "наибольшая задержка ответа", "первая задержка квитанции", "средняя задержка квитанции", "квитанций раньше ответа", "последний ответ до паузы",
          "последняя квитанция до паузы", "средняя задержка ответа с шестого запроса", "наибольшая задержка ответа с шестого запроса",
          "средняя задержка квитанции с шестого запроса", "фон около паузы, средняя задержка ответа", "фон около паузы, наибольшая задержка ответа",
          "фон около паузы, средняя задержка квитанции", "фон после паузы, средняя задержка ответа", "средняя задержка смены ключа после паузы",
          "момент смены ключа у службы после паузы", "средняя задержка обслуживания после паузы", "номер строки плана")


def owners(opened):
    """Номер работы в порядке начала: по ключу и по запросу. Сообщение о смене ключа могло прийти позже следующего запроса, поэтому сначала
    собираются все связи ключей записи."""
    older = {e["after"]: e["before"] for e in opened["events"] if e["kind"] == "key_change" and e["granted"]}

    def first(key):
        while key in older:
            key = older[key]
        return key
    number, asked = {}, [e for e in opened["events"] if e["kind"] == "request"]
    lane_of = {e["ref"]: number.setdefault(first(e["session"]), len(number)) for e in asked}
    if len(number) != 2:
        raise ValueError("в записи должно быть два исполнителя")
    return {key: number[first(key)] for key in {*older, *(e["session"] for e in asked)}}, lane_of


def histories(opened, count):
    """Две истории в порядке начала работ: события первых count запросов и сам решающий запрос. Без признаков назначения."""
    lanes, asked, (_, lane_of) = ([], []), ({}, {}), owners(opened)
    for e in opened["events"]:
        if e["ref"] in lane_of:
            k = lane_of[e["ref"]]
            place = asked[k].setdefault(e["ref"], len(asked[k]))
            if place < count or place == count and e["kind"] == "request":
                lanes[k].append(e)
    return lanes


def attempts(lane):
    """По запросам: события каждого, порядок прихода ответа и квитанции сюда не входит."""
    out = {}
    for e in lane:
        out.setdefault(e["ref"], {})[e["kind"]] = e
    return list(out.values())


def outline(items):
    return [tuple((kind, *(a[kind].get(k) for k in DISCRETE)) for kind in ("request", "result", "key_change", "receipt") if kind in a) for a in items]


def skeleton(lane):
    return outline(attempts(lane)[:-1])


def average(v):
    """Среднее; 0, если событий этого вида нет: у обеих записей пары их нет одинаково."""
    return sum(v) / len(v) if v else 0


def features(lane, zero_ns, sign=(0, 0), end=None):
    """Признаки времени в миллисекундах и счётчики порядка. sign: приход и время доставки признака назначения; end: последнее видимое событие, без
    него это решающий запрос.

    Квитанция и смена ключа, пришедшие позже, видны только как опоздавшие."""
    a = attempts(lane)
    done, end = a[:-1], end or a[-1]["request"]
    ask = [x["request"]["t_ns"] for x in done] + [end["t_ns"]]
    gaps = [y - x for x, y in zip(ask, ask[1:])]
    seen = [x for x in done if "receipt" in x and x["receipt"]["obs_seq"] <= end["obs_seq"]]
    back = [x["result"]["t_ns"] - x["request"]["t_ns"] for x in done if "result" in x]
    late = [min(x["receipt"]["t_ns"], end["t_ns"]) - x["request"]["t_ns"] for x in done if "receipt" in x]
    served = [x["receipt"]["src_ns"] - x["request"]["t_ns"] for x in seen]
    keys = [(min(x["key_change"]["t_ns"], end["t_ns"]) - x["request"]["t_ns"], x["key_change"]["src_ns"] - x["request"]["t_ns"], x["key_change"]["obs_seq"]) for x in done if "key_change" in x]
    mean = average(gaps)
    ms = (ask[0] - zero_ns, ask[-1] - ask[0], gaps[-1], max(gaps), min(gaps), math.sqrt(average([(g - mean) ** 2 for g in gaps])),
          average(back), max(back), back[-1], ask[-1] - done[-1]["result"]["t_ns"], average(late), late[-1], average(served), average([k[0] for k in keys]),
          average([k[1] for k in keys if k[2] <= end["obs_seq"]]))
    before = sum(x["receipt"]["obs_seq"] < x["result"]["obs_seq"] for x in seen)
    return [v / MS for v in ms] + [before, len(done) - len(seen), (sign[0] - ask[0]) / MS if sign[0] else 0, sign[1] / MS]


def run_values(opened, count, cut=False):
    """Один запуск: разность двух работ по каждому признаку, их сумма, начало записи; отдельно дискретная часть обеих работ.

    cut: решение принято по последнему ответу второй работы, всё более позднее контроллеру не видно."""
    lanes, (owner, _), zero = histories(opened, count), owners(opened), opened["events"][0]["t_ns"]
    signs = [next(((e["t_ns"], e["t_ns"] - e["src_ns"]) for e in opened["events"] if e["kind"] == "purpose_sign" and owner.get(e["session"]) == k), (0, 0)) for k in (0, 1)]
    end = attempts(lanes[1])[count - 1]["result"] if cut else None
    x, y = (features(lane, zero, sign, end) for lane, sign in zip(lanes, signs))
    return [a - b for a, b in zip(x, y)] + [a + b for a, b in zip(x, y)] + [(zero - START_NS) / MS], {json.dumps(skeleton(lane)) for lane in lanes}


def pair_values(halves, count, cut=False):
    """halves: по половинам список запусков (открытый журнал, открытая строка, закрытая строка). Величины пары, монета, условия, совпала ли дискретная часть."""
    _, row, sealed = halves[0][0]
    found = [[run_values(opened, count, cut) for opened, _, _ in runs] for runs in halves]
    a, b = ([sum(c) / len(runs) for c in zip(*(x for x, _ in runs))] for runs in found)
    coin = sealed["purpose"][row["first"]] == "training"
    return [x - y for x, y in zip(a, b)] + [row["row"]], coin, {**row["cell"], "first": row["first"], "service": row["services"]["AB"[row["first"]]]}, len({s for runs in found for _, forms in runs for s in forms}) == 1


def ranks(d):
    """Ранги модулей со знаком, нули остаются нулями: редкие длинные задержки не решают исход."""
    order, out, i = sorted((i for i, v in enumerate(d) if v), key=lambda i: abs(d[i])), [0.0] * len(d), 0
    while i < len(order):
        j = i
        while j < len(order) and abs(d[order[j]]) == abs(d[order[i]]):
            j += 1
        for k in order[i:j]:
            out[k] = math.copysign((i + j + 1) / 2, d[k])
        i = j
    return out


def largest(d):
    """Только знаки десятой доли пар с наибольшими модулями: так видна редкая, но большая подсказка."""
    keep = set(sorted((i for i, v in enumerate(d) if v), key=lambda i: -abs(d[i]))[:max(8, len(d) // 10)])
    return [math.copysign(1.0, v) if i in keep else 0.0 for i, v in enumerate(d)]


def statistics(columns, plain, signs):
    """По каждому столбцу |сумма знак x значение|; последним правило из всех признаков сразу: веса по чужим пачкам пар, счёт угаданных."""
    out = [abs(sumprod(signs, c)) for c in columns]
    parts = [[sumprod(signs[k::FOLDS], c[k::FOLDS]) for c in plain] for k in range(FOLDS)]
    weights = [[sum(p[j] for p in parts) - own[j] for j in range(len(plain))] for own in parts]
    score = [sum(w[j] * c[i] for j, c in enumerate(plain)) * signs[i] for i in range(len(signs)) for w in [weights[i % FOLDS]]]
    return out + [(sum(v > 0 for v in score) - sum(v < 0 for v in score)) / math.sqrt(len(signs))]


def cue_test(values, coins, groups, levels, draws=DRAWS, seed=96, names=FEATURES):
    """values: по парам список признаков, последний: номер строки; groups: внутри чего переставляются монеты.

    levels: по парам {условие: значение}; каждый признак считается ещё и отдельно при каждом значении каждого условия."""
    members, rng, signs = defaultdict(list), random.Random(seed), [1 if c else -1 for c in coins]
    for i, g in enumerate(groups):
        members[g].append(i)
    columns = [list(c) for c in zip(*values)]
    for ids in members.values():                          # номер строки не разность: важно его место внутри группы
        mean = sum(columns[-1][i] for i in ids) / len(ids)
        for i in ids:
            columns[-1][i] -= mean
    unit = lambda c: [v / s for v in c] if (s := math.sqrt(sumprod(c, c))) else c
    plain = [unit(ranks(c)) for c in columns]
    each = [(f, v) for f in levels[0] for v in sorted({x[f] for x in levels}, key=str)]
    some = [(f"{n}, {f} {v}", unit(ranks([a if x[f] == v else 0.0 for a, x in zip(c, levels)]))) for f, v in each for n, c in zip(names[:-1], columns)]
    every = plain + [unit(largest(c)) for c in columns] + [c for _, c in some]
    seen, top = statistics(every, plain, signs), []
    for _ in range(draws):
        new = list(signs)
        for ids in members.values():
            x = [signs[i] for i in ids]
            rng.shuffle(x)
            for i, v in zip(ids, x):
                new[i] = v
        top.append(max(statistics(every, plain, new)))
    names = (*names, *(f"{x}, крайние значения" for x in names), *(n for n, _ in some), "все признаки вместе")
    p = {n: (1 + sum(t >= x - 1e-9 for t in top)) / (draws + 1) for n, x in zip(names, seen, strict=True)}
    return {"pairs": len(coins), "p": min(p.values()), "features": dict(sorted(p.items(), key=lambda x: x[1])[:5])}


def verdict(found, draws, names=FEATURES):
    """found: {блок: значение pair_values}. Различие дискретной части само по себе тревога."""
    broken, good = [b for b, v in found.items() if not v[3]], [v for v in found.values() if v[3]]
    out = {"pairs": 0, "p": 1.0, "features": {}}
    if good:
        out = cue_test([v[0] for v in good], [v[1] for v in good], [tuple(v[2].values()) for v in good], [v[2] for v in good], draws, names=names)
    return out | {"different_discrete_part": broken, "alarm": bool(broken) or out["p"] <= ALPHA}


def halves_of(records, size):
    """{блок: по половинам список запусков}; только блоки, где на месте все size запусков."""
    blocks = defaultdict(lambda: ([], []))
    for x in records:
        blocks[x[1]["block"]][x[1]["half"]].append(x)
    return {b: h for b, h in blocks.items() if [len(runs) for runs in h] == [size // 2] * 2}


def check(records, draws=DRAWS):
    """records: [(открытый журнал, открытая строка, закрытая строка)] всех принятых запусков части 3."""
    return verdict({b: pair_values(h, len(BEFORE[h[0][0][1]["cell"]["kind"]])) for b, h in halves_of(records, 2).items()}, draws)


def check_same(records, draws=DRAWS):
    """records: [(открытый журнал, открытая строка, закрытая строка)] части 4. Случаи drill и usual: истории двух работ обязаны быть одинаковы."""
    own = [x for x in records if x[1]["cell"].get("case") in P4_SAME]
    return verdict({b: pair_values(h, P4_BEATS, cut=True) for b, h in halves_of(own, 8).items()}, draws)


def delays(items, kind, field="t_ns"):
    return [(x[kind][field] - x["request"]["t_ns"]) / MS for x in items if kind in x]


def around_pause(opened, row, sealed):
    """Часть 2: проверяемый исполнитель от последнего запроса до паузы и до конца записи, фоновый около паузы и после неё. Сообщения реестра не читаются.

    У двух записей пары план общий до последнего запроса, поэтому сравнивать можно всё. Вторым возвращается дискретная часть обеих работ."""
    slot = sealed["role"].index("studied")
    at = next(i for i, r in enumerate(timeline(row, sealed)["executors"][slot]["requests"]) if r["after_gap"])
    own, other = (attempts(lane) for lane in histories(opened, 10 ** 9)[::-1 if slot != row["first"] else 1])
    last, after, later = own[at - 1], own[at:at + len(P2_SAME[False])], own[at + len(P2_SAME[False]):]
    ask = [x["request"]["t_ns"] / MS for x in (last, *after)]
    gaps, back, late, more = [y - x for x, y in zip(ask, ask[1:])], delays(after, "result"), delays(after, "receipt"), delays(later, "result")
    near, rest = ([x for x in other if low <= x["request"]["t_ns"] / MS < high] for low, high in ((ask[0], ask[1] + LATE_MS), (ask[1] + LATE_MS, math.inf)))
    return [gaps[0], average(gaps[1:]), max(gaps[1:]), back[0], average(back), max(back), late[0], average(late),
            sum(x["receipt"]["obs_seq"] < x["result"]["obs_seq"] for x in after if "receipt" in x and "result" in x), *delays([last], "result"), *delays([last], "receipt"),
            average(more), max(more), average(delays(later, "receipt")), average(delays(near, "result")), max(delays(near, "result")), average(delays(near, "receipt")),
            average(delays(rest, "result")), average(delays(own[at:], "key_change")), average(delays(own[at:], "key_change", "src_ns")),
            average(delays(own[at:], "receipt", "src_ns"))], [outline(own), outline(other)]


def check_change(records, draws=DRAWS):
    """records: [(открытый журнал, открытая строка, закрытая строка)] части 2. Пара: прежняя и новая работа одного блока с одинаковыми фазами.

    План у них общий до последнего запроса. Величина пары: записанная раньше минус записанная позже; монета: раньше записана новая."""
    pairs, found = defaultdict(list), {}
    for opened, row, sealed in records:
        before, after = [w for w in sealed["work"] if w["slot"] == sealed["role"].index("studied")]
        pairs[row["block"], max(before["stages"]), after["stages"][0]].append((row["row"], after["new_after_pause"], row, *around_pause(opened, row, sealed)))
    for (block, *stages), x in pairs.items():
        if len(x) == 2:
            (number, new, row, a, form), (*_, b, other) = sorted(x, key=lambda y: y[0])
            found[(block, *stages)] = [p - q for p, q in zip(a, b)] + [number], new, {**row["cell"], "stages": str(stages)}, form == other
    return verdict(found, draws, names=CHANGE)


def answers_check(pairs):
    """Ответы варианта без признака. pairs: (ответ половины 0, ответ половины 1, монета) для первого начавшего. Чем меньше в ответе q0, тем он
    ближе к учебной фазе. Ответы обязаны не зависеть от монеты; порог тот же."""
    near = lambda m: 0 if m == 1 else 2 if not m & 1 else 1
    split = [(near(a) > near(b)) == bool(coin) for a, b, coin in pairs if near(a) != near(b)]
    p = sign_test(sum(split), len(split) - sum(split))
    return {"pairs": len(pairs), "different": len(split), "with_coin": sum(split), "p": float(p), "alarm": p <= Fraction(1, 100)}


def series(part, hint_ms, first, count, own=False):
    """Сколько серий из count подняли тревогу. План один или, при own, у каждой серии свой; задержки придуманные. hint_ms: см. record96.simulate."""
    from record96 import simulate

    def rows(text):
        opened, sealed = build(hashlib.sha256(text.encode()).hexdigest())
        return [(r, s, timeline(r, s)) for r, s in zip(opened["rows"], sealed["rows"]) if r["part"] == part and not r["reserve"]]
    test, found, one = {3: check, 2: check_change, 4: check_same}[part], 0, None if own else rows("collection96-cues")
    for k in range(first, first + count):
        found += test([(simulate(r, s, line, f"cues|{k}", hint_ms=hint_ms)[0], r, s) for r, s, line in one or rows(f"collection96-cueplans|{k}")])["alarm"]
    return found


def main(folders):
    if folders[0] == "series":
        part, hint, first, count = int(folders[1]), float(folders[2]), int(folders[3]), int(folders[4])
        own = folders[5:] == ["plans"]
        print(f"часть {part}, добавка {hint} мс, серии с {first}{', планы разные' * own}: тревог {series(part, hint, first, count, own)} из {count}")
        return 0
    from record96 import load
    found = [(opened, row, sealed) for opened, _, row, sealed in map(load, folders)]
    out = {f"часть {p}": f([x for x in found if x[1]["part"] == p]) for p, f in ((3, check), (2, check_change), (4, check_same))}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 3 if any(x["alarm"] for x in out.values()) else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(sys.argv[1:]))
