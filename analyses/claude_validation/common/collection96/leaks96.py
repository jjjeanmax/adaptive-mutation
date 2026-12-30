"""Какие подсказки проверка cues96 замечает, а какие пропускает. Искусственные записи частей 3 и 2, в которые внесена подсказка.

    python leaks96.py ЧАСТЬ ПЕРВАЯ СКОЛЬКО       по каждому виду подсказки: в скольких сериях из СКОЛЬКО поднята тревога

Одна серия: все запуски части без запасных. Задержки придуманные (record96.simulate), подсказка вносится сдвигом моментов в открытом журнале,
перестановок 299. Есть ли подсказка на настоящем стенде, программа не показывает: она измеряет, что увидела бы проверка, если бы подсказка была.
"""
import hashlib
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cues96 import check, check_change
from plan96 import build
from record96 import EXECUTORS, MS, simulate
from script96 import timeline

DRAWS = 299
REPLY = ("result", "receipt", "key_change")
RECEIPT = ("receipt",)


class Run:
    """Запуск и то, что нужно для внесения подсказки: чей запрос и какой по счёту."""

    def __init__(self, row, sealed, line, noise):
        self.row, self.sealed, self.line = row, sealed, line
        self.opened, closed = simulate(row, sealed, line, noise)
        self.place = {x["ref"]: (k, x["n"]) for k, name in enumerate(EXECUTORS) for x in closed["journals"][name] if x["event"] == "label"}
        self.owner = {e["session"]: self.place[e["ref"]][0] for e in self.opened["events"] if e["kind"] == "request"}

    def training(self, k):
        return self.sealed["purpose"][k] == "training"

    def changed(self, leak, rng):
        """Копия запуска с внесённой подсказкой: события заново упорядочены по времени и пронумерованы."""
        events = [dict(e) for e in self.opened["events"]]
        leak(self, events, rng)
        events.sort(key=lambda e: e["t_ns"])
        for i, e in enumerate(events, 1):
            e["obs_seq"] = i
        return {**self.opened, "events": events}, self.row, self.sealed


def late(e, ms):
    e["t_ns"] += round(ms * MS)


# ---------- Часть 3: какой работе и когда добавлена задержка ----------
def training(run, k):
    return run.training(k)


def by_service(run, k):
    return run.training(k) == (run.row["services"]["AB"[k]] == "s1")


def by_kind(run, k):
    return {"catalog": run.training(k), "peer": not run.training(k), "opening": False}[run.row["cell"]["kind"]]


def by_timing(run, k):
    return run.training(k) == (run.row["cell"]["timing"] in ("free0", "free20"))


def by_first(run, k):
    return run.training(run.row["first"])


def shift(who, ms, only=None, kinds=(*REPLY, "request")):
    """Сдвиг событий запросов с номерами only (None: всех) у той работы, которую называет who."""
    def leak(run, events, rng):
        for e in events:
            k, n = run.place.get(e["ref"], (None, 0))
            if k is not None and e["kind"] in kinds and (only is None or n in only) and who(run, k):
                late(e, ms)
    return leak


def rare(share, ms):
    """В доле запусков share один из первых шести ответов учебной работы опаздывает на ms."""
    def leak(run, events, rng):
        for k in (0, 1):
            if run.training(k) and rng.random() < share:
                shift(training, ms, {rng.randint(1, 6)}, REPLY)(run, events, rng)
    return leak


def spread(ms):
    """Ответы учебной работы приходят с добавочным разбросом до ms в обе стороны, среднее прежнее."""
    def leak(run, events, rng):
        moved = {ref: rng.uniform(-ms, ms) for ref in run.place}
        for e in events:
            if e["ref"] in run.place and e["kind"] in REPLY and run.training(run.place[e["ref"]][0]):
                late(e, moved[e["ref"]])
    return leak


def swapped(share):
    """Квитанция учебной работы в доле запросов приходит чуть раньше ответа, хотя должна была прийти позже."""
    def leak(run, events, rng):
        result, opening = {e["ref"]: e for e in events if e["kind"] == "result"}, {e["ref"] for e in events if e["kind"] == "key_change"}
        for e in events:
            if e["kind"] == "receipt" and e["ref"] not in opening and run.training(run.place[e["ref"]][0]) and rng.random() < share and e["t_ns"] > result[e["ref"]]["t_ns"]:
                e["t_ns"] = result[e["ref"]]["t_ns"] - 1000
    return leak


def sign(ms):
    """Сообщение с признаком об учебной работе приходит позже."""
    def leak(run, events, rng):
        for e in events:
            if e["kind"] == "purpose_sign" and run.training(run.owner[e["session"]]):
                late(e, ms)
    return leak


def served(ms, kind="receipt", who=training):
    """Момент службы в квитанции или в смене ключа у работы who позже, приход прежний."""
    def leak(run, events, rng):
        for e in events:
            if e["kind"] == kind and who(run, run.place[e["ref"]][0]):
                e["src_ns"] += round(ms * MS)
    return leak


def sent(ms):
    """Признак об учебной работе отправлен раньше, приход прежний: дольше его доставка."""
    def leak(run, events, rng):
        for e in events:
            if e["kind"] == "purpose_sign" and run.training(run.owner[e["session"]]):
                e["src_ns"] -= round(ms * MS)
    return leak


# ---------- Часть 2: задержки у новой работы после паузы ----------
def after_pause(run):
    """Проверяемый исполнитель, номер первого запроса после паузы, новая ли работа."""
    k = run.sealed["role"].index("studied")
    at = next(r["n"] for r in run.line["executors"][k]["requests"] if r["after_gap"])
    return k, at, [w for w in run.sealed["work"] if w["slot"] == k][1]["new_after_pause"]


def fresh(ms, only, kinds=REPLY, share=1.0, when=lambda run: True):
    """Сдвиг у новой работы; only: номера запросов от первого после паузы (он 0); when: условие, при котором медленнее новая, иначе прежняя."""
    def leak(run, events, rng):
        k, at, new = after_pause(run)
        if new == when(run) and rng.random() < share:
            shift(lambda _, slot: slot == k, ms, {at + i for i in only}, kinds)(run, events, rng)
    return leak


def new_work(run, k):
    """У новой работы здесь считаются и запросы до паузы: план у пары до неё общий, поэтому сдвиг момента службы виден в тех же признаках."""
    slot, _, new = after_pause(run)
    return new and k == slot


def beside(ms):
    """Медленнее ответы второго исполнителя около начала новой работы первого."""
    def leak(run, events, rng):
        k, at, new = after_pause(run)
        start = next(e["t_ns"] for e in events if run.place.get(e["ref"]) == (k, at))
        for e in events:
            if new and e["ref"] in run.place and run.place[e["ref"]][0] != k and e["kind"] in REPLY and -300 * MS <= e["t_ns"] - start <= 650 * MS:
                late(e, ms)
    return leak


KINDS = {
    3: {"подсказки нет": {0: lambda *_: None},
        "второй ответ учебной, мс": {x: shift(training, x, {2}, REPLY) for x in (0.3, 0.5, 0.7, 1)},          # обычный запрос
        "третий ответ учебной, мс": {x: shift(training, x, {3}, REPLY) for x in (0.3, 0.5, 0.7, 1)},          # в catalog и peer это вход, с ним и смена ключа
        "все квитанции учебной, мс": {x: shift(training, x, None, RECEIPT) for x in (0.1, 0.2)},
        "одна квитанция учебной, мс": {x: shift(training, x, {3}, RECEIPT) for x in (0.5, 1, 2)},
        "квитанция раньше ответа, доля запросов": {x: swapped(x) for x in (0.1, 0.2)},
        "один запрос учебной позже, мс": {x: shift(training, x, {4}) for x in (0.4, 1)},
        "вся учебная работа позже, мс": {x: shift(training, x) for x in (0.05, 0.1)},
        "один ответ позже на 8 мс, доля запусков": {x: rare(x, 8) for x in (0.05, 0.1, 0.2)},
        "разброс ответов учебной, мс": {x: spread(x) for x in (0.5, 0.9)},
        "знак зависит от службы, мс": {1: shift(by_service, 1, None, REPLY)},
        "знак зависит от вида запроса, мс": {1: shift(by_kind, 1, None, REPLY)},
        "знак зависит от режима, мс": {1: shift(by_timing, 1, None, REPLY)},
        "обе работы медленнее, если первой началась учебная, мс": {1: shift(by_first, 1, None, REPLY)},
        "сообщение с признаком, мс": {5: sign(5)},
        "признак отправлен раньше, приход прежний, мс": {x: sent(x) for x in (0.3, 1)},
        "смена ключа учебной, мс": {x: shift(training, x, None, ("key_change",)) for x in (0.3, 0.5, 1)},
        "момент службы в квитанции, мс": {0.3: served(0.3)},
        "момент службы в смене ключа, мс": {x: served(x, "key_change") for x in (0.3, 1)}},
    2: {"подсказки нет": {0: lambda *_: None},
        "третий ответ новой работы, мс": {x: fresh(x, {2}) for x in (0.5, 1, 2)},
        "первая квитанция новой работы, мс": {x: fresh(x, {0}, RECEIPT) for x in (0.5, 1)},
        "первый запрос новой работы позже, мс": {x: fresh(x, {0}, (*REPLY, "request")) for x in (0.2, 0.5)},
        "первый ответ у одной новой работы из десяти, мс": {x: fresh(x, {0}, share=0.1) for x in (5, 10, 15)},
        "ответы на шестой, седьмой и восьмой запросы, мс": {x: fresh(x, {5, 6, 7}) for x in (1, 5)},
        "последний ответ до паузы, мс": {1: fresh(1, {-1})},
        "ответы второго исполнителя около начала новой работы, мс": {1: beside(1)},
        "смена ключа новой работы, мс": {x: fresh(x, range(1000), ("key_change",)) for x in (0.5, 1, 2)},
        "момент службы в квитанциях новой работы, мс": {x: served(x, who=new_work) for x in (0.1, 0.3)},
        "знак зависит от смены службы, мс": {1: fresh(1, range(5), when=lambda run: run.row["cell"]["move"])},
        "знак зависит от длины паузы, мс": {1: fresh(1, range(5), when=lambda run: run.row["cell"]["pause_s"] == 4)}},
}


def measure(part, first, count, kinds=None):
    """{вид: {величина: число серий с тревогой}} по сериям first .. first + count - 1."""
    opened, sealed = build(hashlib.sha256(b"collection96-cues").hexdigest())
    rows = [(r, s, timeline(r, s)) for r, s in zip(opened["rows"], sealed["rows"]) if r["part"] == part and not r["reserve"]]
    test, kinds = {3: check, 2: check_change}[part], kinds or KINDS[part]
    found = {name: dict.fromkeys(sizes, 0) for name, sizes in kinds.items()}
    for k in range(first, first + count):
        runs = [Run(*x, f"cues|{k}") for x in rows]
        for name, sizes in kinds.items():
            for size, leak in sizes.items():
                rng = random.Random(f"{k}|{name}|{size}")
                found[name][size] += test([run.changed(leak, rng) for run in runs], draws=DRAWS)["alarm"]
    return found


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    part, first, count = map(int, sys.argv[1:])
    for name, sizes in measure(part, first, count).items():
        for size, alarms in sizes.items():
            print(f"{name} | {size} | {alarms} из {count}")
