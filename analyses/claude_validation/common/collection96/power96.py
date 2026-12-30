"""Сколько записей хватает и что по ним можно утверждать. Точные расчёты под принятые количества; записи и прогнозы не читаются.

    python power96.py power96.json STATS96.md      пересчитать, записать числа и вписать таблицы в текст

Вероятности относятся к распределению, из которого план берёт начальные числа, а не к организациям. Моделирование есть только там,
где перебор слишком велик (часть 4 с неполным предотвращением), его начальное число постоянно.
"""
import json
import math
import random
import sys
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from closure96 import MAIN_PAIRS
from decide96 import sign_test
from plan96 import SPARES
from predict96 import insert, table

ALPHA, TESTS = 0.05, len(MAIN_PAIRS)                            # главные сравнения вариантов, поправка Холма
GRID, OPEN = 216, 72                                            # часть 1: девять ячеек; три ячейки, где норма не предрешена
CHANGED, NEW = 48, 96                                           # часть 2, та же служба или другая: новая работа с другим назначением; вся новая работа
PAIRS, TIMING_PAIRS, SEQUENCES, HALVES = 192, 48, 32, 64        # часть 3: пар всего и на режим; часть 4: последовательностей и половин с разной историей, столько же с одинаковой
DEPTH_RIGHT = 47                                                # столько верных q3 и q5 подряд даёт история глубины 48 (отчёт 335)
# часть: строк в блоке и, по видам условий запаса, основных блоков на условие и число таких условий
SPARE = {"часть 1": (11, ((6, 4),)), "часть 2": (6, ((12, 4),)), "часть 3": (2, ((16, 12),)), "часть 4": (8, ((16, 2), (8, 4)))}


def pmf(n, p):
    if p in (0, 1):
        return [float(k == n * p) for k in range(n + 1)]
    return [math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(p) + (n - k) * math.log1p(-p)) for k in range(n + 1)]


def cdf(k, n, p):
    return min(1.0, math.fsum(pmf(n, p)[:k + 1])) if k >= 0 else 0.0


def solve(f, low, high):
    """Корень возрастающей функции."""
    for _ in range(60):
        mid = (low + high) / 2
        low, high = (mid, high) if f(mid) < 0 else (low, mid)
    return (low + high) / 2


def upper(k, n, alpha=ALPHA):
    """Точная односторонняя верхняя граница доли неудач, если их k из n (Клоппер и Пирсон)."""
    return 1.0 if k >= n else solve(lambda p: alpha - cdf(k, n, p), 0.0, 1.0)


def needed(share, bad, alpha=ALPHA):
    """Наименьшее n, при котором bad неудач ещё позволяют утверждать долю успехов не меньше share."""
    n = bad + 1
    while cdf(bad, n, 1 - share) > alpha:
        n += 1
    return n


@lru_cache(None)
def limit(m, alpha):
    """Наименьшее число случаев в одну сторону из m, при котором точный критерий значим. None: такого нет."""
    return next((k for k in range(m // 2 + 1, m + 1) if sign_test(k, m - k) <= alpha), None)


def paired_power(n, gain, loss, alpha):
    """Вероятность показать, что первый лучше: на доле gain записей он преобладает, на доле loss уступает."""
    total = 0.0
    for m, w in enumerate(pmf(n, gain + loss)):
        if m and w > 1e-14 and (k := limit(m, alpha)) is not None:
            total += w * (1 - cdf(k - 1, m, gain / (gain + loss)))
    return total


def difference(gain, against, prevent, ratio):
    """Разность потерь phase - direct на последовательности: значение -> вероятность.

    direct верно выбирает учебную работу ровно в одной половине. С вероятностью gain phase верно в обеих половинах, against: ни в
    одной, иначе выборы совпадают. Смена действует с вероятностью prevent, кого бы ни выбрали: верная тогда предотвращает выдачу,
    неверная отнимает штатную запись. Не подействовавшая смена никому не мешает."""
    good, wrong, out = {1.0: 1 - prevent, 0.0: prevent}, {1.0: 1 - prevent, 1.0 + ratio: prevent}, {}
    for w, (a, b) in ((gain, (good, good)), (against, (wrong, wrong)), (1 - gain - against, (good, wrong))):
        for (x, p), (y, q), (u, r), (v, s) in ((i, j, k, m) for i in a.items() for j in b.items() for k in good.items() for m in wrong.items()):
            d = (x + y - u - v) / 2
            out[d] = out.get(d, 0) + w * p * q * r * s
    return {d: p for d, p in out.items() if p > 0}


@lru_cache(None)
def flip_tail(sizes):
    """Критерий случайных знаков: наименьшая |сумма| в половинах, значимая при 0,05. sizes: сколько слагаемых величины 1, 2, 3, 4 половины."""
    dist, top = [1], sum(k * n for k, n in enumerate(sizes, 1))
    for k, n in enumerate(sizes, 1):
        for _ in range(n):
            new = [0] * (len(dist) + 2 * k)
            for i, w in enumerate(dist):
                new[i] += w
                new[i + 2 * k] += w
            dist = new
    total, tail, best = 2 ** sum(sizes), 0, None
    for i in range(len(dist) - 1, top, -1):
        tail += dist[i]
        if 2 * tail > ALPHA * total:
            break
        best = i - top if dist[i] else best
    return best


def flip_power(dist, trials=4000):
    """Доля серий из SEQUENCES последовательностей, где phase признана лучше. Моделирование с точным критерием внутри."""
    rng, keys, w, good = random.Random(96), [round(2 * k) for k in dist], list(dist.values()), 0
    for _ in range(trials):
        x = rng.choices(keys, w, k=SEQUENCES)
        least = flip_tail(tuple(sum(abs(v) == k for v in x) for k in range(1, 5)))
        good += least is not None and -sum(x) >= least
    return good / trials


def named_power(prevent, trials=4000):
    """Доля серий, где named лучше и direct, и бездействия сразу. Смена действует с вероятностью prevent, кого бы ни выбрали; без смены цель достигнута."""
    rng, good = random.Random(97), 0
    for _ in range(trials):
        direct, control = [], []
        for _ in range(SEQUENCES):
            a, b, c, d = (rng.random() < prevent for _ in range(4))      # две верные смены named, верная и неверная direct
            named = (not a) + (not b)
            direct.append(named - ((not c) + 1 + d))
            control.append(named - 2)
        good += all(sum(x) < 0 and (least := flip_tail(tuple(sum(abs(v) == k for v in x) for k in range(1, 5)))) is not None and -sum(x) >= least for x in (direct, control))
    return good / trials


def spare_enough(run_fails, rows, kinds):
    """Вероятность, что SPARES запасных блоков на условие хватит. Запуски портятся независимо, портится весь блок, запасной тоже может испортиться."""
    p = 1 - (1 - run_fails) ** rows
    return math.prod(math.fsum(w * (1 - cdf(k - 1, SPARES, 1 - p)) for k, w in enumerate(pmf(blocks, p)[:SPARES + 1])) ** conditions for blocks, conditions in kinds)


def compute():
    v = {"needed": {str(s): [needed(s, k) for k in (0, 1, 2)] for s in (0.95, 0.9, 0.8)},
         "bounds": {str(n): [upper(k, n) for k in (0, 1, 2)] for n in (12, 24, CHANGED, HALVES, OPEN, NEW, PAIRS, GRID)},
         "bounds_main": {str(n): [upper(k, n, ALPHA / (TESTS + 1)) for k in (0, 1, 2)] for n in (CHANGED, NEW)}}
    v["requests"] = {str(n): {"wrong": n // 5, "excluded": n // 20, "depth": min(1.0, DEPTH_RIGHT / n)} for n in (9, 19, 20, 38, 58, 59, 75, 150)}
    v["one_side"] = {str(k): next(m for m in range(1, 20) if sign_test(m, 0) <= ALPHA / k) for k in range(TESTS, 0, -1)}
    v["part1"] = [{"gain": g, "loss": l, "all": paired_power(GRID, g, l, ALPHA / TESTS), "open": paired_power(OPEN, g, l, ALPHA / TESTS)}
                  for g, l in ((0.05, 0), (0.1, 0), (0.1, 0.02), (0.1, 0.05), (0.15, 0.05), (0.2, 0.1))]
    v["part1_detectable"] = {str(l): [solve(lambda x: paired_power(n, l + x, l, ALPHA / TESTS) - 0.8, 0.001, 0.6) for n in (OPEN, GRID)] for l in (0, 0.02, 0.05, 0.1)}
    v["part1_false"] = {str(d): 2 * paired_power(GRID, d / 2, d / 2, ALPHA / TESTS) for d in (0.05, 0.1, 0.3, 0.6)}
    v["part2_pass"] = {str(p): (1 - p) ** CHANGED for p in (0.0025, 0.005, 0.01, 0.02, 0.05, 0.1)}
    v["late_pass"] = {str(p): cdf(1, TIMING_PAIRS, p) for p in (0.0025, 0.005, 0.01, 0.02, 0.05, 0.1)}
    v["part4"] = []
    for prevent, against in ((1.0, 0.0), (1.0, 0.1), (0.8, 0.0), (0.8, 0.1), (0.5, 0.0), (0.5, 0.1)):
        row = {"prevent": prevent, "against": against, "power": {}}
        for delta in (0.25, 0.15, 0.1, 0.05):
            gain = against + delta / prevent                    # c = L: верный выбор вместо неверного уменьшает среднюю потерю половины на 2 prevent
            row["power"][str(delta)] = flip_power(difference(gain, against, prevent, 1))
        v["part4"].append(row)
    v["part4_goal_only"] = {str(d): flip_power(difference(2 * d / 0.8, 0.0, 0.8, 0)) for d in (0.25, 0.15, 0.1, 0.05)}
    v["part4_false"] = flip_power(difference(0.2, 0.2, 0.8, 1))
    v["part4_named"] = {str(p): named_power(p) for p in (1.0, 0.8, 0.5, 0.4, 0.3, 0.2, 0.1)}      # named лучше direct и control сразу
    v["part4_exact_check"] = {str(d): [paired_power(SEQUENCES, d, 0, ALPHA), flip_power(difference(d, 0.0, 1.0, 1))] for d in (0.05, 0.1, 0.15, 0.25)}
    v["spare"] = {k: {str(p): spare_enough(p, *x) for p in (0.001, 0.002, 0.005, 0.01)} for k, x in SPARE.items()}
    return json.loads(json.dumps(v), parse_float=lambda x: round(float(x), 5))


def num(x, digits=3):
    return f"{x:.{digits}f}".replace(".", ",")


def bound(x):
    """Верхняя граница округляется только вверх."""
    return num(math.ceil(1000 * x - 1e-6) / 1000)


def share(x):
    return f"{100 * float(x):g} %".replace(".", ",")


def tables(v):
    rows = lambda d, f=num: [[k, *map(f, x)] for k, x in d.items()]
    return {
        "needed": table(["Утверждение", "0 неудач", "1", "2"], [[f"не меньше {share(k)}", *x] for k, x in v["needed"].items()]),
        "bounds": table(["Случаев", "0 неудач", "1", "2"], rows(v["bounds"], bound) + [[f"{n}, сразу для {TESTS + 1} главных вариантов", *map(bound, x)] for n, x in v["bounds_main"].items()]),
        "requests": table(["Запросов на этап", "можно неверных и неоднозначных", "можно исключений", "предел доли верных из-за глубины 48"],
                          [[n, x["wrong"], x["excluded"], num(x["depth"])] for n, x in v["requests"].items()]),
        "part1": table(["Новый лучше на доле записей", "хуже на доле", "216 записей", "72 записи"], [[share(r["gain"]), share(r["loss"]), num(r["all"], 2), num(r["open"], 2)] for r in v["part1"]]),
        "detect": table(["Доля записей с обратным исходом", "72 записи", "216 записей"], [[share(k), *map(num, x)] for k, x in v["part1_detectable"].items()]),
        "chance": table(["Настоящая доля неудач", *(share(k) for k in v["part2_pass"])],
                        [["часть 2: 0 ошибок из 48", *(num(x, 2) for x in v["part2_pass"].values())], ["free80: не больше 1 из 48", *(num(x, 2) for x in v["late_pass"].values())]]),
        "part4": table(["Верный выбор предотвращает", "phase хуже в обеих половинах", *(f"разность {num(float(d), 2)}" for d in v["part4"][0]["power"])],
                       [[share(r["prevent"]), share(r["against"]), *(num(x, 2) for x in r["power"].values())] for r in v["part4"]]),
        "named": table(["Смена действует", *(share(p) for p in v["part4_named"])], [["named лучше и direct, и control", *(num(x, 2) for x in v["part4_named"].values())]]),
        "spare": table(["Часть", *(f"сбой {share(p)} запусков" for p in v["spare"]["часть 1"])], [[k, *(num(x, 2) for x in r.values())] for k, r in v["spare"].items()])}


def main(argv):
    v = compute()
    Path(argv[0]).write_text(json.dumps(v, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    text = Path(argv[1])
    text.write_text(insert(text.read_text(encoding="utf-8"), tables(v)), encoding="utf-8", newline="\n")
    print(json.dumps(v, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
