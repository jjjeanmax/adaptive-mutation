"""Представление записи -> вход вариантов -> ответ варианта на каждый запрос.

    python adapt96.py КОПИЯ_MAIN МЕСТА.json ПАПКА_ОТКРЫТЫХ ПОТЕРИ.json ПРОГНОЗЫ      прогнозы, по одному файлу на вариант

ПАПКА_ОТКРЫТЫХ: open.json записей частей 1-3, каждый в своей папке. ПОТЕРИ.json: {record: начальное число потерь}, это losses.json рабочего
корня, его пишет seal96; о назначении оно ничего не говорит. Закрытая часть и план программе не нужны, открытый план до вскрытия не передаётся.
В файле прогнозов ответы записи и представления идут одной строкой: по два шестнадцатеричных знака на запрос в порядке журнала (pack, unpack).

Вариант получает события одной линии (исполнитель с действующим ключом) строго по порядку: выдаёт ответ на запрос, затем
получает результат этого запроса. Назначение, роль и этап сюда не попадают, признак назначения вариантам не передаётся.

    schema = Schema(КАТАЛОГ_МОДУЛЕЙ)              # каталог с phase_request_*.py
    ответы, счёт = run(представление, schema, сборка, work="strict")   # сборка() возвращает новый экземпляр варианта
"""
import importlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import views96
from plan96 import LOSS, MASKS
from rules96 import ALL

CODE = {"G": 1, "D": 1, "C": 2, "O": 3, "H": 4, "J": 4, "R": 5, "X": 6}      # номера видов операции в опубликованных модулях


class Schema:
    """Типы записей берутся из опубликованных модулей, своих определений здесь нет."""

    def __init__(self, folder):
        if folder not in sys.path:
            sys.path.insert(0, folder)
        arrival = importlib.import_module("phase_request_arrival")
        self.Call, self.Result, self.Seen = arrival.Call, arrival.Result, arrival.Seen
        self.Note = importlib.import_module("phase_request_outcome_history").Note
        self.Grant = importlib.import_module("phase_request_ingress").Grant


class Line:
    def __init__(self, model):
        self.model, self.sites, self.pending, self.done, self.mail = model, {}, None, set(), []
        self.asked = []                                   # моменты запросов: по ним видно, что регистрация опоздала
        self.fresh = self.closed = False


def run(view, schema, build, *, work="ignore"):
    """Ответы {ref запроса: множество фаз} и счёт особых случаев.

    work: ignore - сообщения реестра работ не используются; strict - новая работа, о которой сообщили до её первого запроса,
    начинает новый экземпляр; если сообщение пришло после её первого запроса, до него отвечает прежний экземпляр, после него
    ответ «все фазы» до конца записи. Закрытая линия всегда отвечает «все фазы».
    Ключ принимается, только если он назван в view["sessions"] или в записи key_change: так же поступает опубликованный Split."""
    if work not in ("ignore", "strict"):
        raise ValueError("режим регистрации работы")
    lines, known, answers, count, moved = {}, set(view["sessions"]), {}, Counter(), {}

    def close(line, why):
        if not line.closed:
            line.closed = True
            count["линий закрыто: " + why] += 1

    def finish(line, **result):
        q, line.pending = line.pending, None
        line.done.add(q.token)
        if not line.closed:
            try:
                good = line.model.finish(q.token, **result) and not line.model.disabled
            except (ValueError, TypeError, OverflowError):
                good = False
            if not good:
                close(line, "результат не принят")

    def request(e):
        key, at = e["session"], e["t_ns"]
        line = lines.get(key)
        if line is None:
            line = lines[key] = Line(build())
            if key not in known:
                close(line, "ключ неизвестного происхождения")
        if line.fresh:
            line = lines[key] = Line(build())
        if line.pending is not None:                      # план не допускает наложения: прежний запрос закончен, сведений о нём нет
            q = line.pending
            count["конец без сведений"] += 1
            finish(line, **({"authorizations": ()} if q.kind == CODE["O"] else {"ordinary": (schema.Result(q.token, q.before, None, False), None, None)}))
        q = schema.Call(e["ref"], key, e["method"], line.sites.setdefault(e["service"], len(line.sites)), CODE[e["op"]])
        early = [r for r in line.mail if r["t_ns"] < at]
        line.mail = [r for r in line.mail if r["t_ns"] >= at]
        count["квитанций отложено из-за равного времени"] += len(line.mail)
        line.pending = q
        line.asked.append(at)
        if line.closed:
            return ALL
        seen = tuple(schema.Seen(r["ref"], r["after"], r["t_ns"]) for r in early)
        notes = tuple(schema.Note(r["ref"], r["before"], r["after"], r["returned_ns"], r["t_ns"], r["ok"]) for r in early)
        try:
            mask = line.model.issue((at, q, seen, None, None, notes), subtype=e["op"] if e["op"] in "HJ" else None)
            good = not line.model.disabled
        except (ValueError, TypeError, OverflowError):
            good = False
        if not good:
            close(line, "вход не принят")
        return mask if good else ALL

    for e in view["events"]:
        kind = e["kind"]
        if kind == "request":
            answers[e["ref"]] = request(e)
        elif kind in ("result", "key_change"):
            line = next((x for x in lines.values() if x.pending is not None and x.pending.token == e["ref"]), None)
            if line is None:                              # у входа приходят оба сообщения, запрос заканчивает key_change
                continue
            q = line.pending
            if kind == "key_change":
                finish(line, authorizations=(schema.Grant(q.token, e["before"], line.sites.get(e["service"], -1), e["after"], e["granted"]),))
                if e["granted"]:
                    lines[e["after"]] = lines.pop(q.before)
                    known.add(e["after"])
                    moved[e["before"]] = e["after"]
                    moved.pop(e["after"], None)               # цепочка ключей всегда кончается действующим
            elif q.kind != CODE["O"]:                     # код ответа на вход смену ключа не подтверждает
                finish(line, ordinary=(schema.Result(q.token, e["after"], e["status"], e["joined"]), None, e["size"]))
        elif kind == "receipt":
            line = next((x for x in lines.values() if e["ref"] in x.done or x.pending is not None and x.pending.token == e["ref"]), None)
            if line is None or e["returned_ns"] > e["t_ns"]:      # в обоих случаях одинаково для всех вариантов
                count["квитанций не передано"] += 1
            else:
                line.mail.append(e)
        elif kind == "work_start" and work == "strict":
            key = e["session"]                                # реестр мог назвать прежний ключ того же исполнителя
            while key in moved:
                key = moved[key]
            line = lines.get(key)
            count["сообщение о неизвестной работе"] += line is None
            if line is not None and any(t >= e["since_ns"] for t in line.asked):
                count["регистрация опоздала"] += 1
                close(line, "регистрация опоздала")
            elif line is not None:
                count["начата новая работа"] += 1
                line.fresh = True
        elif kind not in ("work_start", "work_continue", "purpose_sign"):
            raise ValueError("неизвестный вид записи " + kind)
    return answers, +count


def forecast(opened, schema, build, loss_seed=None, count=None):
    """Прогнозы варианта по одной открытой записи: {имя представления: {ref запроса: множество фаз}}.

    Виды, для которых нужен признак, не считаются: варианты его не читают. С loss_seed добавлены копии с потерями: «вид|доля|маска» и first.
    count: сюда добавляется счёт особых случаев по записи без потерь, в том числе квитанций, отложенных из-за равного времени."""
    names = views96.OPEN_VIEWS[views96.registry(opened)]
    views = {name: views96.build(opened, None, name) for name in names}
    if loss_seed:
        views["first"] = views96.build(opened, None, names[-1], {"kind": "first"})
        for kind, rates in LOSS.items():
            for rate in rates:
                for n in range(1, MASKS + 1):
                    views[f"{kind}|{rate}|{n}"] = views96.build(opened, None, names[-1], {"kind": kind, "rate": rate, "n": n}, loss_seed)
    out = {}
    for name, v in views.items():
        out[name], special = run(v, schema, build, work="strict")
        if count is not None and name == names[-1]:
            count.update(special)
    return out


def asked(opened):
    return [e["ref"] for e in opened["events"] if e["kind"] == "request"]


def pack(opened, found):
    """{представление: {ref: множество фаз}} -> {представление: строка}."""
    return {name: bytes(got[ref] for ref in asked(opened)).hex() for name, got in found.items()}


def unpack(opened, packed):
    return {name: dict(zip(asked(opened), bytes.fromhex(x), strict=True)) for name, x in packed.items()}


def main(argv):
    import closure96
    root, places, folder, seeds, out = argv
    read = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))
    variants, schema = closure96.load(root, read(places)), Schema(str(Path(root) / closure96.LAB))
    opened, seeds = [read(p) for p in sorted(Path(folder).glob("*/open.json"))], read(seeds)
    if not opened or {o["record"] for o in opened} != seeds.keys():
        raise SystemExit("нужны записи вида ПАПКА/имя/open.json и начальные числа потерь ровно для них")
    Path(out).mkdir()
    for name, build in variants.items():
        count = Counter()
        found = {o["record"]: pack(o, forecast(o, schema, build, seeds[o["record"]], count)) for o in opened}
        (Path(out) / f"{name}.json").write_text(json.dumps(found), encoding="utf-8", newline="\n")
        print(name, "особые случаи без потерь:", dict(count) or "нет")
    print("записей", len(opened), "вариантов", len(variants))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
