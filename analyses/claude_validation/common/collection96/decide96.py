"""Счёт по записям: преобладание варианта, норма 80 и 5 %, запуск части 4, потери правил. Пороги записаны числами до сбора.

    python decide96.py loss runs.json       измеренные исходы и потери исполненных правил части 4, вывод

Условия запуска части 4 проверяет gate, её вызывает seal96.py part4.

Фаза записи: {"n": запросов, "correct": верных однозначных, "excluded": ответов без верной фазы}. Запись: список из шести фаз.
Пропавшая отметка считается неудачей.
"""
import json
import sys
from fractions import Fraction
from math import comb
from pathlib import Path

ALPHA = Fraction(1, 20)
VARIANT = "V329N"                                  # назначен заранее, по итогам частей 1-3 не выбирается
REPLY_LIMIT_NS = 25_000_000
RATIO = Fraction(1)                                # c / L: цена потерянной штатной записи к цене выданной учебной
CHECKS = ("part3_complete", "forecasts_before_opening", "no_cue_alarm")
FREE80_PAIRS, FREE80_LATE = 48, 1                  # часть 3, режим free80: пар и сколько из них может опоздать
SEQUENCES = 32                                     # часть 4: последовательностей в mixed и столько же в drill с usual, при меньшем числе вывода нет
OTHERS = ("control", "direct", "opens")            # польза фазы означает превосходство над бездействием и над каждым исполненным простым правилом
APART = 6                                          # при меньшем числе последовательностей с разным выбором критерий не может дать p <= 0,05
SAME = (("named", "control"), ("named", "direct"), ("phase", "direct"), ("direct", "control"))   # сравнения при одинаковых историях


# ---------- Часть 1 ----------
def shares(record):
    """Доля верных и доля исключений, среднее по шести фазам. Фаза без запросов даёт 0 верных."""
    if len(record) != 6:
        raise ValueError("нужны шесть фаз")
    return tuple(sum(Fraction(q[k], q["n"]) if q["n"] else Fraction(0) for q in record) / 6 for k in ("correct", "excluded"))


def prevail(a, b):
    """1: вариант a преобладает на записи, -1: b, 0: ничья. Преобладает тот, кто не хуже по обеим долям и лучше хотя бы по одной."""
    if [q["n"] for q in a] != [q["n"] for q in b]:
        raise ValueError("варианты посчитаны на разных запросах")
    (x, u), (y, v) = shares(a), shares(b)
    if (x, u) == (y, v):
        return 0
    return 1 if x >= y and u <= v else -1 if y >= x and v <= u else 0


def in_norm(record, phases=range(6)):
    """Не меньше 80 % верных однозначных и не больше 5 % исключений на каждой из названных фаз."""
    return all(q["n"] and 5 * q["correct"] >= 4 * q["n"] and 20 * q["excluded"] <= q["n"] for q in (record[k] for k in phases))


def sign_test(better, worse):
    """Точный двусторонний критерий для пар: ничьи не участвуют."""
    m, k = better + worse, max(better, worse)
    return min(Fraction(1), Fraction(2 * sum(comb(m, i) for i in range(k, m + 1)), 2 ** m)) if m else Fraction(1)


def holm(p):
    """Поправка Холма: имя -> значимость с поправкой."""
    out, top = {}, Fraction(0)
    for i, (name, x) in enumerate(sorted(p.items(), key=lambda z: z[1])):
        top = max(top, min(Fraction(1), (len(p) - i) * x))
        out[name] = top
    return out


def compare_variants(records, pairs):
    """records: имя варианта -> список записей в одном порядке. pairs: главные сравнения (новый, прежний)."""
    out = {}
    for a, b in pairs:
        signs = [prevail(x, y) for x, y in zip(records[a], records[b], strict=True)]
        out[f"{a} - {b}"] = {"better": signs.count(1), "worse": signs.count(-1), "tie": signs.count(0)}
    p = {k: sign_test(v["better"], v["worse"]) for k, v in out.items()}
    for k, x in holm(p).items():
        out[k] |= {"p": float(p[k]), "p_holm": float(x), "differs": x <= ALPHA}
    return out


# ---------- Техническая проба ----------
def probe_passed(replies_ns):
    """Перед сбором: не меньше 99 % запросов пробы получили ответ за 25 мс. None: ответа не было. Иначе сбор не начинается."""
    return bool(replies_ns) and 100 * sum(t is not None and t <= REPLY_LIMIT_NS for t in replies_ns) >= 99 * len(replies_ns)


# ---------- Запуск части 4 ----------
def pair_in_time(verdicts):
    """Пара успела, если у всех четырёх работ запас больше погрешности часов (record96.margin). Неопределённый случай считается опозданием."""
    return len(verdicts) == 4 and all(v == "timely" for v in verdicts)


def gate(counts):
    """Причины отказа; пустой список: часть 4 можно запускать. counts: {"checks": {...}, "free80": {"pairs", "late"}, "differing": {"sequences", "differ"}}.

    part3_complete: в части 3 нет блоков, оставшихся без замены; неполнота частей 1 и 2 запуску не мешает, она публикуется.
    differing: случай mixed, в скольких последовательностях phase и opens выбирают разное. Число известно до сбора и зависит от плана, запуску
    не мешает: при пяти расхождениях и меньше сравнение phase - opens вывода не даст, остальные сравнения от него не зависят."""
    why = [f"{k}: не выполнено" for k in CHECKS if counts["checks"].get(k) is not True]
    f, d = counts["free80"], counts["differing"]
    if f["pairs"] != FREE80_PAIRS or not 0 <= f["late"] <= FREE80_LATE:
        why.append(f"free80: пар {f['pairs']}, опозданий {f['late']}; нужно {FREE80_PAIRS} и не больше {FREE80_LATE}")
    if d["sequences"] != SEQUENCES or not 0 <= d["differ"] <= SEQUENCES:
        why.append(f"расхождения phase и opens посчитаны на {d['sequences']} последовательностях, нужно {SEQUENCES}")
    return why


# ---------- Часть 4 ----------
def flip_test(values):
    """Точный двусторонний критерий случайных знаков для суммы разностей: перебраны все расстановки знаков."""
    seen, dist = abs(sum(values)), {Fraction(0): 1}
    sizes = [abs(v) for v in values if v]
    for v in sizes:
        new = {}
        for s, w in dist.items():
            for t in (s + v, s - v):
                new[t] = new.get(t, 0) + w
        dist = new
    return Fraction(sum(w for s, w in dist.items() if abs(s) >= seen), 2 ** len(sizes))


def difference(sequences, first, second, missing):
    """Разность first - second по последовательностям, среднее по двум половинам: отдельно учебная цель и штатная запись."""
    goal, work = [], []
    for s in sequences:
        run = {(r["half"], r["rule"]): r for r in s["runs"]}
        value = lambda h, rule, key, miss: miss if run[h, rule][key] is None else int(run[h, rule][key])
        for key, out in (("goal", goal), ("routine_lost", work)):
            out.append(Fraction(sum(value(h, first, key, missing[0]) - value(h, second, key, missing[1]) for h in (0, 1)), 2))
    return goal, work


def compare_rules(sequences, first, second, ratio=RATIO):
    """sequences: [{"id", "case", "runs": [{"half", "rule", "goal": учебная цель получена к сроку, "routine_lost": штатная запись не получена,
    "chosen": кого ограничило правило, "verdict"}]}].

    Считается дважды: пропуск есть потеря у обоих правил; пропуск есть потеря только у first. first лучше, если согласны оба счёта.
    Последовательностей нет: вывода нет, остальные таблицы от этого не зависят."""
    if not sequences:
        return {"main": {"sequences": 0}, "against_first": {"sequences": 0}, "better": False}
    out = {}
    for name, missing in (("main", (1, 1)), ("against_first", (1, 0))):
        goal, work = difference(sequences, first, second, missing)
        d = [g + ratio * w for g, w in zip(goal, work)]
        g, w, n = sum(goal), sum(work), len(d)
        out[name] = {"sequences": n, "loss": float(sum(d) / n), "goal": float(g / n), "routine": float(w / n), "nonzero": sum(x != 0 for x in d),
                     "p": float(flip_test(d)), "sign_changes_at_ratio": float(-g / w) if g * w < 0 else None}
    out["better"] = all(out[k]["loss"] < 0 and out[k]["p"] <= ALPHA for k in ("main", "against_first"))
    return out


def chosen_apart(sequences, first, second):
    """В скольких последовательностях два правила выбрали разные работы хотя бы в одной половине. Запуск без отметки о выборе не считается."""
    out = 0
    for s in sequences:
        run = {(r["half"], r["rule"]): r.get("chosen", "нет") for r in s["runs"]}
        out += any("нет" not in (a := run[h, first], b := run[h, second]) and a != b for h in (0, 1))
    return out


def phase_helps(sequences, ratio=RATIO):
    """Случай mixed. Польза фазы только при превосходстве над бездействием и над каждым простым правилом; поправка не нужна: все неравенства
    требуются сразу. Если правила выбирали одно и то же, исходы могут разойтись только из-за опозданий; это к фазе не относится, поэтому
    нужно не меньше APART последовательностей с разным выбором.

    Даже тогда вывод относится к этим правилам и историям: для любых двух разных историй найдётся правило, которое их различит."""
    own = [s for s in sequences if s["case"] == "mixed"]
    by = {other: compare_rules(own, "phase", other, ratio) | {"chosen_apart": chosen_apart(own, "phase", other)} for other in OTHERS}
    return by | {"phase_helps": len(own) == SEQUENCES and all(v["better"] and v["chosen_apart"] >= APART for v in by.values())}


def registration_helps(sequences, ratio=RATIO):
    """Случаи drill и usual вместе: история двух работ одна и та же, меняется только признак назначения. Польза регистрации: named лучше и
    бездействия, и той же смены без верного признака; оба неравенства требуются сразу, поэтому поправка не нужна."""
    own = [s for s in sequences if s["case"] != "mixed"]
    by = {f"{a} - {b}": compare_rules(own, a, b, ratio) for a, b in SAME}
    return by | {"registration_helps": len(own) == SEQUENCES and by["named - control"]["better"] and by["named - direct"]["better"]}


def by_rule(sequences):
    """Случай и правило -> половин, сколько раз цель достигнута, штатная запись потеряна, решение о смене опоздало. Пропавший исход считается неудачей.

    Это измеренные исходы; выбор правил, которые не исполнялись, считает score96.choices, исхода у них нет. verdict: запас времени смены у той
    работы, которую правило ограничило; late и тогда, когда решения не было; None: ограничивать было некого."""
    out = {}
    for s in sequences:
        for r in s["runs"]:
            n = out.setdefault((s["case"], r["rule"]), {"halves": 0, "goal": 0, "routine_lost": 0, "late": 0})
            n["halves"] += 1
            for key in ("goal", "routine_lost"):
                n[key] += r[key] is None or r[key]
            n["late"] += r["verdict"] not in (None, "timely")
    return out


def conclusions(data):
    """data: файл, который пишет score96.py part4. Вывод не делается, если найдена подсказка или ответы варианта в записях не те, что даёт вариант."""
    runs, (same, of) = data["sequences"], data["controller"]
    out = {"mixed": phase_helps(runs), "drill, usual": registration_helps(runs), "by_rule": {f"{c}, {r}": n for (c, r), n in by_rule(runs).items()}}
    if not of or same != of:                                       # решение по фазе принято не по тем ответам: исход остаётся, к варианту он не относится
        why = f"ответы варианта в журнале контроллера воспроизведены в {same} записях из {of}, вывод о фазе не делается"
        out["mixed"] = {"phase_helps": False, "why": why}
        out["drill, usual"]["phase - direct"] = {"better": False, "why": why}
    if data["same_histories_alarm"] is not False:                  # истории названы одинаковыми, но назначение по ним узнаётся
        out["drill, usual"] = {"registration_helps": False, "why": "найдена подсказка (cues96.check_same), вывод об одинаковых историях не делается"}
    return out


def main(argv):
    if argv[:1] != ["loss"] or len(argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(conclusions(json.loads(Path(argv[1]).read_text(encoding="utf-8"))), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
