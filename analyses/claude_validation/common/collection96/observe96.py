"""Сколько назначений и фаз вообще можно назвать верно при заданном представлении. Ответы вариантов не нужны.

    python observe96.py ПЛАН_ОТКР ПЛАН_ЗАКР [ТЕКСТ.md]      две таблицы; с третьим именем вписываются в текст (места: observe, apart)

Правило любой сложности видит только свой вход. Если на одном входе встречаются разные верные ответы, оно верно не чаще, чем самый
частый из них. Поэтому предел: сумма по входам наибольшего числа одинаковых верных ответов. Вход в части 3: условия ячейки, кто начал
первым, служба, половина, место работы и признак. Вход в части 2: длина паузы, смена службы, последний этап до паузы и то, что пришло от
реестра. Остальные открытые поля строки в части 2 (кто начал первым, службы, место работы) предел не меняют: это проверено отдельным
расчётом. Номера строки и блока и порядок в блоке не входят: они случайны. Предел считается для среднего по монетам: в одном сборе случайное
правило может угадать и больше.

Вторая таблица: когда по самим запросам становится видно, какая работа началась после паузы (вопрос из сообщения 104).
"""
import json
import sys
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from predict96 import insert, of, parting, table

VIEWS3 = {"none": "признака нет", "late": "признак пришёл поздно", "stale": "признак прежней версии", "timely": "признак вовремя, верен всегда",
          "wrong": "признак вовремя, у 1/8 пар ложный"}
VIEWS2 = {"hidden": "о работе ничего", "late": "сообщение ещё не пришло", "timely": "сообщение о работе вовремя", "both": "то же и назначение"}


def best(items):
    """Наибольшее число верных ответов. items: (вход, верный ответ)."""
    seen = defaultdict(Counter)
    for known, truth in items:
        seen[known][truth] += 1
    return sum(max(c.values()) for c in seen.values())


def deciding(opened, sealed, view):
    """Часть 3: по работе на решающем запросе."""
    out = []
    for r, s in zip(opened["rows"], sealed["rows"]):
        if r["part"] == 3 and not r["reserve"]:
            for w in s["work"]:
                k, p = w["slot"], s["purpose"]
                sign = {"timely": p[k], "wrong": p[1 - k] if s["sign"]["wrong"] else p[k], "stale": ("прежняя версия", s["sign"]["stale"][k])}.get(view)
                out.append(((*r["cell"].values(), r["first"], r["services"]["A"], r["half"], k, sign), w["target_stage"]))
    return out


def resumed(opened, sealed, view, new_only):
    """Часть 2: по записи на первом запросе после паузы."""
    out = []
    for r, s in zip(opened["rows"], sealed["rows"]):
        if r["part"] == 2 and not r["reserve"]:
            slot = s["role"].index("studied")
            a, b = [w for w in s["work"] if w["slot"] == slot]
            if b["new_after_pause"] or not new_only:
                told = {"timely": b["new_after_pause"], "both": (b["new_after_pause"], b["purpose"])}.get(view)
                out.append(((r["cell"]["pause_s"], r["cell"]["move"], max(a["stages"]), told), b["stages"][0]))
    return out


def apart(opened, sealed):
    """Часть 2, новые работы: [(переход, пауза, общих запросов после паузы, мс от возобновления до первого различия, мс от сообщения реестра)].

    Меняются только назначение и фаза новой работы. Расписание, прежняя история обеих линий и сообщения реестра остаются. Исход запроса
    считается известным в момент отправки. Поэтому до первого различия назначение не назовёт никакое правило; после него может назвать не всякое."""
    out = []
    for r, s in zip(opened["rows"], sealed["rows"]):
        if r["part"] == 2 and not r["reserve"] and any(w.get("new_after_pause") for w in s["work"]):
            slot, at, k, _, a, messages = parting(r, s)
            told = next(m["at_ms"] for m in messages if m["slot"] == slot)
            out.append((r["cell"]["move"], r["cell"]["pause_s"], k - at, a[k]["at_ms"] - a[at]["at_ms"], a[k]["at_ms"] - told))
    return out


def bound(common, rares):
    """Сколько пар могут остаться неразличимыми при норме 80 и 5 %. common: запросов общей фазы; rares: (запросов редкой фазы, пар).

    На неразличимой паре ответ «общая» есть исключение редкой фазы, ответ «редкая» есть исключение общей, неоднозначный не верен
    нигде. Отсюда две границы; третья: число самих пар."""
    wrong, miss = lambda n: n // 20, lambda n: n // 5
    return min(sum(k for _, k in rares), wrong(common) + sum(min(k, miss(n)) for n, k in rares), miss(common) + sum(min(k, wrong(n)) for n, k in rares))


def check_formula():
    """Проверка формулы на количествах серии 332: 768 пар, из них различить надо не меньше 560. Старые данные не читаются."""
    left = 2 * bound(576, [(192, 192), (192, 192)])            # две одинаковые группы
    return 768 - left


def report(opened, sealed):
    rows = []
    for view, name in VIEWS3.items():
        items = deciding(opened, sealed, view)
        n = best(items)
        rows.append(["часть 3, решающий запрос", name, of(n, len(items)), str(Fraction(n, len(items)))])
    for new_only, name2 in ((False, "часть 2, первый запрос, все типы"), (True, "часть 2, первый запрос, новая работа")):
        for view, name in VIEWS2.items():
            items = resumed(opened, sealed, view, new_only)
            n = best(items)
            rows.append([name2, name, of(n, len(items)), str(Fraction(n, len(items)))])
    found, later, span = apart(opened, sealed), [], lambda v: f"{min(v):.0f}-{max(v):.0f}"
    for move in (False, True):
        for pause in sorted({x[1] for x in found}):
            n, ms, told = zip(*(x[2:] for x in found if x[:2] == (move, pause)))
            later.append(["другая" if move else "та же", f"{pause:g} с".replace(".", ","), len(n), span(n), span(ms), span(told)])
    return {"observe": table(["Место", "Что известно до запроса", "верно можно назвать не больше", "доля"], rows),
            "apart": table(["Служба", "Пауза", "новых работ", "первых запросов общие", "первое различие, мс от возобновления", "мс от сообщения реестра"], later)}


def main(argv):
    opened, sealed = (json.loads(Path(p).read_text(encoding="utf-8")) for p in argv[:2])
    tables = report(opened, sealed)
    if len(argv) > 2:
        text = Path(argv[2])
        text.write_text(insert(text.read_text(encoding="utf-8"), tables), encoding="utf-8", newline="\n")
    print(tables["observe"], tables["apart"], sep="\n\n")
    print("проверка формулы на количествах 332: различить не меньше", check_formula(), "пар из 768")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
