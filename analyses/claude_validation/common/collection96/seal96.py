"""Печати сбора: ведомости в одной цепочке и отказ, если порядок нарушен.

    before      до сбора: протокол, открытый план, программы, варианты, предсказания, итог пробы; отпечатки закрытого плана и ответов на плановых
                отметках. План тут же строится заново из двух объявленных чисел
    after       после записи частей 1-3: программа проверяет все записи, заменяет блоки, кладёт принятые открытые журналы в рабочий корень
    forecasts   прогнозы, по одному файлу на вариант
    opened      вскрытие частей 1-3; после него прогнозы запечатать нельзя
    part4       допуск части 4: счётчики считает сама программа (score96.admission), условия проверяет decide96.gate
    after4      после записи части 4
    opened4     вскрытие части 4

Каждая ведомость хранит отпечаток предыдущей. Отпечатки before, after и forecasts публикуются до следующего шага и передаются
вскрытию отдельно: иначе цепочку, переписанную задним числом, не отличить от настоящей.

Кто что знает. Хранитель ведёт сбор и знает закрытую часть, поэтому записи принимает и замены выбирает не он, а collect. До вскрытия другая
сторона получает open/, losses.json, программы и ведомости. Открытый план ей до вскрытия не передаётся, известен только его отпечаток: по
плану и записям видно, какие две записи составляют пару. Поэтому и перечень закрытых файлов остаётся у хранителя (closed_after.json), в
ведомости стоит один его отпечаток: в перечне есть отпечатки строк плана. Прогнозы присылает другая сторона, печать ставит хранитель.
Закрытые строки части 4, ответы на её плановых отметках и число хранителя при вскрытии частей 1-3 не отдаются: по ответам назначение видно
так же, как по строкам. split делит и закрытый план, и ответы.

Порядок запусков держится на журнале launches.jsonl в папке записей: программа записи вносит строку до запуска (note_launch), каждая строка
хранит отпечаток предыдущей и отпечаток записи предыдущего запуска, первая хранит отпечаток ведомости before или part4. Удаление, повтор и
перестановка внутри журнала поэтому видны, а запись, изменённая или заменённая после следующего запуска, получает код C1_CHANGED и негодна.
Отрезать последние строки и повторить запуски или составить весь журнал задним числом хранитель может, момента запуска журнал не доказывает.
Против этого отметка журнала (её печатает check: отпечаток последней строки вместе с отпечатком последней записи) публикуется по ходу сбора и
передаётся after: если такой отметки не получается, печати нет. До первой отметки всё держится на слове хранителя, как и закрытость.

    python seal96.py split     ФАЙЛ_ЗАКР ПЛАН_ОТКР ЧАСТИ_123.json ЧАСТЬ_4.json            закрытый план или ответы на плановых отметках
    python seal96.py before    КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ СОСТАВ.json ЧИСЛО_ХРАНИТЕЛЯ
    python seal96.py check     КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ПАПКА_ЗАПИСЕЙ                 без печати: негодные записи, что ещё записать
    python seal96.py after     КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ПАПКА_ЗАПИСЕЙ [incomplete] [ОТМЕТКА ...]      (after4 так же)
                               incomplete: сбор закончен неполным; ОТМЕТКА: опубликованная отметка журнала запусков
    python seal96.py forecasts КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ПАПКА
    python seal96.py opened    КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ЗАКР_123.json ОТПЕЧАТОК ...
    python seal96.py part4     КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ПАПКА_ЗАПИСЕЙ ПЛАН_ЗАКР ОТВЕТЫ_4.json
    python seal96.py opened4   КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ЗАКР_4.json ЧИСЛО_ХРАНИТЕЛЯ ОТПЕЧАТОК ...

СОСТАВ.json: {"files": {"protocol": [...], "plan": [...], "programs": [...], "variants": [...], "predictions": [...], "probe": [один файл]},
"open_plan": путь, "variants": [имена], "closed": [закрытый план целиком и частями, ответы на плановых отметках частями], "origin":
{"keeper_sha256": отпечаток числа хранителя, "other": число другой стороны}}. Какие файлы в наборах обязательны, сказано в REQUIRED. Пути
относительно своего корня, через «/». Вместо числа хранителя можно написать @файл. ПАПКА_ЗАПИСЕЙ лежит в закрытом корне, в ней папка на каждый запуск, в том числе негодный (record96.save).

Программа не узнает, что закрытую часть прочитали в обход неё. Если собирает и считает одно лицо, закрытость держится на его слове.
"""
import json
import os
import re
import sys
from hashlib import sha256
from importlib.machinery import all_suffixes
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
import decide96
import record96
import views96
from closure96 import VARIANTS
from plan96 import CLOSED_NAMES, CLOSED_VALUES, LOSS, MASKS, PURPOSES, build, commit, dump, joint, names_and_values, substitute
from predict96 import lanes
from script96 import timeline

STAGES = ("before", "after", "forecasts", "opened", "part4", "after4", "opened4")
SETS = {"protocol", "plan", "programs", "variants", "predictions", "probe"}
REQUIRED = {"protocol": {"PROTOCOL96.md", "FORMAT96.md", "STATS96.md", "CUES96.md"}, "variants": {"variants96.json", "golden96.json"}, "predictions": {"PREDICT96.md"}}
PUBLISHED = {"opened": ("before", "after", "forecasts"), "opened4": ("before", "after", "forecasts", "part4", "after4")}
RECORD_CLOSED = {"role", "stage", "stages", "target_stage", "salt", "seeds", "outcome", "first_use", "new_after_pause"}
PLAN_PARTS = {"after": {1, 2, 3}, "opened": {1, 2, 3}, "after4": {4}, "opened4": {4}}
AFTER = {"opened": "after", "opened4": "after4"}
OPEN, LOSSES, LAUNCHES = "open", "losses.json", "launches.jsonl"      # рабочий корень: open/имя записи/open.json и losses.json; папка записей: launches.jsonl
LOSS_VIEWS = ("first", *(f"{kind}|{rate}|{n}" for kind, rates in LOSS.items() for rate in rates for n in range(1, MASKS + 1)))
FILE_TIME = 1_767_225_600                      # одно время изменения у всех открытых файлов: порядок записи по нему не виден


class Refused(Exception):
    """Печать или вскрытие невозможны; причина в тексте."""


def need(ok, why):
    if not ok:
        raise Refused(why)


def digest(path):
    """Отпечаток без различия концов строк CRLF и LF."""
    return sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save(path, body):
    Path(path).write_text(json.dumps(body, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def inside(root, name):
    p = PurePosixPath(name)
    need(str(p) == name and ".." not in p.parts and not p.is_absolute() and not re.search(r"[:\\]", name), f"недопустимый путь: {name}")
    need((Path(root) / name).is_file(), f"нет файла: {name}")
    return Path(root) / name


def fingerprint(root, names):
    need(names and len(set(names)) == len(names), "перечень файлов пуст или повторяется")
    return {n: digest(inside(root, n)) for n in sorted(names)}


def same(root, files, what):
    for name, want in files.items():
        need(digest(inside(root, name)) == want, f"{what}: изменён файл {name}")


def closed_words(path, names, values=CLOSED_VALUES):
    """Закрытые имена и значения в открытом файле .json или .jsonl."""
    text = Path(path).read_text(encoding="utf-8")
    items = map(json.loads, filter(str.strip, text.splitlines())) if Path(path).suffix == ".jsonl" else [json.loads(text)]
    return sorted({x for item in items for k, v in names_and_values(item) for x in ({k} & names) | ({v} & values if isinstance(v, str) else set())})


# ---------- Ведомости ----------
def put(folder, stage, body):
    """Записать ведомость один раз и вернуть её отпечаток."""
    path = Path(folder) / f"{stage}.json"
    with path.open("x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"stage": stage, **body}, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    return digest(path)


def chain(folder, stage):
    """Все предыдущие ведомости на месте и связаны, самой этой и последующих ещё нет. Возвращает их и отпечаток последней."""
    k = STAGES.index(stage)
    for s in STAGES[k:]:
        need(not (Path(folder) / f"{s}.json").exists(), f"ведомость {s} уже есть" if s == stage else f"порядок нарушен: {s} раньше, чем {stage}")
    return linked(folder, STAGES[:k])


def linked(folder, stages):
    """Ведомости названных шагов, каждая продолжает предыдущую, и отпечаток последней."""
    done, last = {}, None
    for s in stages:
        path = Path(folder) / f"{s}.json"
        need(path.is_file(), f"нет ведомости {s}")
        done[s] = load(path)
        need(done[s]["stage"] == s and done[s].get("previous") == last, f"ведомость {s} не продолжает предыдущую")
        last = digest(path)
    return done, last


def running(files):
    """Исполняются запечатанные программы: у каждого модуля рядом с этим файлом, у списка вариантов и у контрольного набора есть запечатанный с тем же
    отпечатком. Посторонний модуль, в том числе собранный без исходного текста, тоже повод для отказа: он мог бы подменить модуль стандартной
    библиотеки. Файлы вариантов сверяет closure96.load."""
    here, module = Path(__file__).resolve().parent, tuple(all_suffixes())
    sealed = {PurePosixPath(n).name: x for k in ("programs", "variants") for n, x in files[k].items()}
    beside = {p.name for p in here.iterdir() if p.name.endswith(module) or any((p / ("__init__" + x)).is_file() for x in module)} | REQUIRED["variants"]
    wrong = sorted(n for n in beside if n not in sealed or not (here / n).is_file() or sealed[n] != digest(here / n))
    need(not wrong, f"исполняется не та программа, что запечатана: {wrong}")


def unchanged(root, done):
    """Ни один уже запечатанный открытый файл не изменился, и считают те же программы."""
    running(done["before"]["files"])
    for kind, files in done["before"]["files"].items():
        same(root, files, kind)
    for stage in ("after", "after4"):
        if stage in done:
            same(root, done[stage]["open"], "открытая часть")
    if "forecasts" in done:
        same(root, done["forecasts"]["files"], "прогнозы")


def sealed_folder(done, stage, folder):
    """Папка записей та самая, что запечатана: копия с правлеными отметками не проходит."""
    need(PurePosixPath(folder).as_posix() == done[stage]["folder"], f"папка записей {folder} не та, что запечатана: {done[stage]['folder']}")
    return folder


def closed_files(closed_root, done, stage):
    """Перечень закрытых файлов шага after или after4. В ведомости стоит только его отпечаток."""
    path = inside(closed_root, f"closed_{stage}.json")
    need(digest(path) == done[stage]["closed"], "закрытая часть: изменён перечень файлов")
    return load(path)


def secret_files(closed, opened):
    """Закрытые файлы без открытых журналов, которые по ведомости лежат и в рабочем корне. opened: пути этих журналов в рабочем корне."""
    names = {PurePosixPath(n).parent.name for n in opened}
    return {n: x for n, x in closed.items() if PurePosixPath(n).name != "open.json" or PurePosixPath(n).parent.name not in names}


def evidence(root, folder, closed_root, stage, absent=None):
    """Вход счёта: ведомости до вскрытия stage включительно; ни открытые, ни закрытые файлы после печати не менялись.

    absent: сюда вносятся имена закрытых файлов, запечатанных до сбора, которых здесь нет: у другой стороны до конца сбора нет строк части 4
    и плана целиком. Без него каждый файл обязателен. Записи нужны все в любом случае."""
    done, _ = linked(folder, STAGES[:STAGES.index(stage) + 1])
    unchanged(root, done)
    before = done["before"]["closed"]
    if absent is not None:
        absent += [n for n in before if not (Path(closed_root) / n).is_file()]
    same(closed_root, {n: x for n, x in before.items() if n not in (absent or ())} | closed_files(closed_root, done, AFTER[stage]), "закрытая часть")
    return done


def whole_plan(root, closed_root, before):
    """Закрытый план целиком: его отпечаток назван в открытом."""
    want = load(inside(root, before["open_plan"]))["sealed_sha256"]
    name = next((n for n, x in before["closed"].items() if x == want), None)
    need(name is not None, "среди закрытых файлов нет закрытого плана, отпечаток которого назван в открытом")
    return load(inside(closed_root, name))["rows"]


def apart(root, closed, rows):
    """Закрытый файл не лежит в рабочем корне даже под другим именем, и ни в одном файле там нет закрытой строки: её выдаёт соль."""
    salts = {r["salt"].encode() for r in rows}
    for p in sorted(x for x in Path(root).rglob("*") if x.is_file()):
        need(digest(p) not in closed.values() and not salts & set(re.findall(rb"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", p.read_bytes())), f"закрытая часть лежит в рабочем корне: {p.name}")


def prepared(opened, secret, closed_root, names):
    """До сбора готовы строки плана и ответы на плановых отметках обеими частями: после печати добавить их уже нельзя, а вскрытие и счёт идут по ним.
    Ответ есть у каждого варианта на каждый запрос каждой строки, запасной тоже; у ответов, посчитанных по другому плану, число запросов не то."""
    found, plan = [load(inside(closed_root, n)) for n in names if n.endswith(".json")], {r["row"]: r for r in opened["rows"]}
    for parts, name in (({1, 2, 3}, "частей 1-3"), ({4}, "части 4")):
        rows = [s for s in secret if plan[s["row"]]["part"] in parts]
        need(any(type(x) is dict and x.get("rows") == rows for x in found), f"среди закрытых файлов нет отдельно строк плана {name} (команда split)")
        told = next((x for x in found if type(x) is dict and x.keys() == {str(s["row"]) for s in rows}), None)
        need(told is not None, f"среди закрытых файлов нет отдельно ответов на плановых отметках {name} (команда split)")
        for s in rows:
            asked, have = lanes(plan[s["row"]], s, timeline(plan[s["row"]], s)), told[str(s["row"])]
            need(type(have) is dict and have.keys() == asked.keys() and all(type(have[k]) is dict and have[k].keys() == set(VARIANTS) and all(answers(x, len(asked[k][0])) for x in have[k].values()) for k in asked),
                 f"ответы на плановых отметках {name}: у строки {s['row']} нет ответов всех вариантов на все запросы этого плана")


def seal_before(root, folder, closed_root, spec, keeper):
    """keeper: число хранителя. Оно проверяется сразу, в ведомость идёт только его отпечаток."""
    chain(folder, "before")
    need(set(spec["files"]) == SETS, "нужны наборы: " + ", ".join(sorted(SETS)))
    lack = sorted(n for k, names in REQUIRED.items() for n in names - {PurePosixPath(x).name for x in spec["files"][k]})
    need(not lack, f"в составе нет обязательных файлов: {lack}")
    need(sorted(spec["variants"]) == sorted(VARIANTS), "список вариантов не тот, что в closure96")
    need(spec["open_plan"] in spec["files"]["plan"], "открытый план не входит в набор plan")
    files = {k: fingerprint(root, v) for k, v in spec["files"].items()}
    running(files)
    found = closed_words(Path(root) / spec["open_plan"], CLOSED_NAMES)
    need(not found, f"в открытом плане закрытое: {found}")
    probe = load(Path(root) / next(iter(files["probe"])))
    need(len(files["probe"]) == 1 and probe["passed"] is True and probe["plan_sha256"] != digest(Path(root) / spec["open_plan"]), "техническая проба не пройдена или сделана по этому же плану")
    origin, body = spec["origin"], {"previous": None, "files": files, "open_plan": spec["open_plan"], "variants": sorted(spec["variants"]), "closed": fingerprint(closed_root, spec["closed"])}
    need(set(origin) == {"keeper_sha256", "other"} and all(re.fullmatch("[0-9a-f]{32,}", x) for x in origin.values()), "не объявлены числа, из которых построен план")
    check_origin(root, body["open_plan"], origin, keeper)
    secret = whole_plan(root, closed_root, body)
    prepared(load(Path(root) / body["open_plan"]), secret, closed_root, spec["closed"])
    apart(root, body["closed"], secret)
    return put(folder, "before", body | {"origin": origin})


# ---------- Запись ----------
def record_print(path):
    """Отпечаток записи: имена и отпечатки всех файлов её папки; None, если записи не осталось."""
    files = sorted(p for p in Path(path).iterdir() if p.is_file()) if Path(path).is_dir() else []
    return sha256("".join(f"{p.name} {digest(p)}\n" for p in files).encode()).hexdigest() if files else None


def journal(folder, start):
    """Строки плана в порядке запусков, отпечатки строк журнала и отпечатки записей. Первым из отпечатков строк стоит start, отпечаток ведомости,
    после которой запись разрешена. Отпечаток записи стоит в строке следующего запуска, поэтому у последнего запуска его ещё нет."""
    rows, prints, noted, path = [], [start], [], Path(folder) / LAUNCHES
    text = path.read_bytes() if path.is_file() else b""
    need(not text or text.endswith(b"\n"), "последняя строка журнала запусков не дописана: такой запуск не начинался, следующий note_launch её уберёт")
    for n, line in enumerate(text.splitlines(), 1):
        try:
            x = json.loads(line)
        except ValueError:
            x = None
        need(type(x) is dict and x == {"launch": n, "previous": prints[-1], "record": x.get("record"), "row": x.get("row")} and (n > 1 or x["record"] is None),
             f"журнал запусков: строка {n} не продолжает предыдущую")
        rows.append(x["row"])
        prints.append(sha256(line).hexdigest())
        noted += [x["record"]] * (n > 1)
    return rows, prints, noted


def in_turn(rows, order):
    """Основные строки идут в порядке плана, строки каждого запасного блока тоже."""
    lanes = {}
    for n in order:
        lanes.setdefault(rows[n]["block"] if rows[n]["reserve"] else None, []).append(n)
    return all(x == sorted(x) for x in lanes.values())


def note_launch(plan, folder, parts, start, row, last=None):
    """Внести запуск в журнал. Программа записи вызывает это до запуска и пишет полученный номер в closed.json (поле launch).

    last: имя папки с записью предыдущего запуска, None, если записи от него не осталось или запуск первый. Её отпечаток входит в строку.
    Отказ, если строки нет в этих частях плана, она уже запускалась, идёт не по порядку или её запасной блок сейчас не назначен. Недописанная
    последняя строка (обрыв питания) убирается: запуск после неё не начинался."""
    path, rows = Path(folder) / LAUNCHES, {r["row"]: r for r in plan["rows"] if r["part"] in parts}
    if path.is_file() and not (text := path.read_bytes()).endswith(b"\n"):
        path.write_bytes(text[:text.rfind(b"\n") + 1])
    order, prints, _ = journal(folder, start)
    need(last is None or order and (Path(folder) / last / "row_open.json").is_file() and load(Path(folder) / last / "row_open.json").get("row") == order[-1],
         f"папка {last} не от предыдущего запуска")
    need({row, *order} <= rows.keys(), f"строки {row} нет в этих частях плана")
    need(row not in order, f"строка {row} уже запускалась")
    need(in_turn(rows, [*order, row]), f"строка {row} идёт не в порядке плана")
    block = rows[row]["block"]
    if rows[row]["reserve"] and block not in {rows[n]["block"] for n in order}:
        need(block in collect(plan, folder, parts, start)["waiting"], f"запасной блок {block} сейчас не назначен")
    with path.open("ab") as f:
        f.write(json.dumps({"launch": len(order) + 1, "previous": prints[-1], "record": last and record_print(Path(folder) / last), "row": row}, sort_keys=True).encode() + b"\n")
        f.flush()
        os.fsync(f.fileno())
    return len(order) + 1


def read_runs(folder, rows, start):
    """Порядок запусков, папка каждой записанной строки, нарушения и отметки журнала после каждого запуска. Негоден запуск, от которого записи не
    осталось, и запуск, запись которого не та, что была, когда в журнал вносили следующий."""
    (order, prints, noted), found, bad = journal(folder, start), {}, {}
    need(set(order) <= rows.keys(), f"в журнале запусков строки не из этих частей плана: {sorted(set(order) - rows.keys())[:5]}")
    need(in_turn(rows, order), "запуски сделаны не в порядке плана")
    for p in sorted(x for x in Path(folder).iterdir() if x.is_dir()):
        try:
            row = load(p / "row_open.json")
            n = row["row"]
        except (OSError, ValueError, KeyError, TypeError):
            continue                                                    # к какой строке относится папка, неизвестно; в журнале эта строка останется без записи
        need(row == rows.get(n), f"запись {p.name}: такой строки в этих частях плана нет")
        need(n not in found, f"строка {n} записана дважды")
        need(n in order, f"запись {p.name}: такого запуска в журнале нет")
        found[n] = p.name
        try:
            record = record96.load(p)
            bad[n] = {b["code"] for b in record96.validate(*record)}
            need(bad[n] or record[0]["record"] == p.name, f"папка {p.name} названа не по записи")
            need(bad[n] or record[1]["launch"] == order.index(n) + 1, f"запись {p.name}: номер запуска не тот, что в журнале")
        except (OSError, ValueError, LookupError, TypeError, AttributeError):
            bad[n] = {"S1_MISSING"}
    bad, now = {n: bad.get(n, {"S1_MISSING"}) for n in order if bad.get(n, True)}, [record_print(Path(folder) / found[n]) if n in found else None for n in order]
    for n, was, have in zip(order, noted, now):
        if was != have:
            bad[n] = bad.get(n, set()) | {"C1_CHANGED"}
    return order, found, bad, [sha256(f"{line} {record}".encode()).hexdigest() for line, record in zip(prints[1:], noted + now[-1:])]


def collect(plan, folder, parts, start):
    """Какие записи частей parts приняты и какие блоки заменены. Прогнозы на вход не подаются. Журнал получателя нужен только для полноты: за
    использованием обязана идти отметка приёма; когда она пришла и достигнута ли цель, на отбор не влияет.

    Запись принята, если record96.validate не нашла нарушений. Блок, где хоть один запуск негоден или пропущен, заменяется целиком первым
    свободным запасным с теми же условиями; негодный запасной назван в skipped с причиной. Запуск пропущен, если его строки в журнале нет, а
    более поздняя уже есть; пока поздней нет, блок не закончен, и замену ему не ищут. Возвращает: good {строка: папка}, replaced, missing (блоки
    без замены, не начатые и не законченные), skipped, bad {строка: коды}, waiting (какие запасные надо записать), left (не начатые блоки),
    unfinished (начатые и не законченные), marks (отметки журнала после каждого запуска)."""
    rows, blocks, latest = {r["row"]: r for r in plan["rows"] if r["part"] in parts}, {}, {}
    order, found, bad, marks = read_runs(folder, rows, start)
    for r in rows.values():
        blocks.setdefault(r["block"], []).append(r["row"])
    lane = lambda n: rows[n]["block"] if rows[n]["reserve"] else None
    for n in order:
        latest[lane(n)] = n
    launched, spare, begun = set(order), {r["block"] for r in rows.values() if r["reserve"]}, {rows[n]["block"] for n in order}
    why = lambda b: ", ".join(sorted({c for n in blocks[b] for c in (bad.get(n, ()) if n in launched else ("S1_MISSING",) * (n < latest.get(lane(n), -1)))}))
    failed = {b: why(b) for b in blocks if b not in spare and why(b)}
    while more := {x["by"]: why(x["by"]) for x in substitute(plan, failed) if x["by"] in begun and why(x["by"])}:
        failed |= more
    unfinished = [b for b in blocks if b in begun and b not in failed and not launched >= set(blocks[b])]
    swaps = substitute(plan, failed)
    waiting, extra = [x["by"] for x in swaps if x["by"] and x["by"] not in begun], begun & spare - {x["by"] for x in swaps} - failed.keys()
    need(not extra, f"запасные блоки записаны без надобности или не по очереди: {sorted(extra)}")
    for x in swaps:
        x["by"] = x["by"] if x["by"] in begun and x["by"] not in unfinished else None
    left = [b for b in blocks if b not in spare | begun | failed.keys()]
    good = {n: found[n] for b in blocks if b in begun and b not in failed and b not in unfinished for n in blocks[b]}
    return {"good": good, "replaced": swaps, "missing": left + [b for b in unfinished if b not in spare] + [x["block"] for x in swaps if x["by"] is None],
            "skipped": [{"block": b, "reason": failed[b]} for b in failed if b in spare], "bad": {n: sorted(c) for n, c in bad.items()}, "waiting": waiting, "left": left,
            "unfinished": unfinished, "marks": marks}


def seal_after(root, folder, closed_root, records, stage="after", incomplete=False, marks=()):
    """records: папка записей в закрытом корне. В части 4 признак назначения открыт по протоколу, поэтому его значения там допустимы.

    incomplete: сбор закончен, хотя записаны не все блоки или нужные запасные; без этого слова программа откажет и назовёт их.
    marks: отметки журнала запусков, опубликованные по ходу сбора: каждая обязана получиться и сейчас."""
    done, last = chain(folder, stage)
    unchanged(root, done)
    before = done["before"]
    same(closed_root, before["closed"], "закрытая часть")
    secret, place = whole_plan(root, closed_root, before), Path(closed_root) / records
    found = collect(load(Path(root) / before["open_plan"]), place, PLAN_PARTS[stage], last if stage == "after4" else digest(Path(folder) / "before.json"))
    need(found["good"], "принятых записей нет")
    need(set(marks) <= set(found["marks"]), "опубликованной отметки нет в журнале запусков: журнал или последняя запись перед ней переписаны")
    need(incomplete or not found["waiting"] + found["left"] + found["unfinished"],
         f"сбор не закончен: записать запасные {found['waiting']}, не закончены блоки {found['unfinished']}, не начатых блоков {len(found['left'])} (seal96.py check)")
    names, opened = sorted(found["good"].values()), []
    for name in names:
        target = Path(root) / OPEN / name / "open.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((place / name / "open.json").read_bytes())
        words = closed_words(target, RECORD_CLOSED, CLOSED_VALUES - (set(PURPOSES) if stage == "after4" else set()))
        need(not words, f"в открытой записи {name} закрытое: {words}")
        opened.append(f"{OPEN}/{name}/open.json")
    if stage == "after":                                                # начальные числа потерь нужны для прогнозов, о назначении они ничего не говорят
        seeds = {r["row"]: r["seeds"]["loss"] for r in secret}
        save(Path(root) / LOSSES, {name: seeds[n] for n, name in found["good"].items()})
        opened.append(LOSSES)
    for name in opened:
        os.utime(Path(root) / name, (FILE_TIME, FILE_TIME))
    closed = fingerprint(closed_root, [p.relative_to(closed_root).as_posix() for p in place.rglob("*") if p.is_file()])
    apart(root, before["closed"] | secret_files(closed, opened), secret)
    save(Path(closed_root) / f"closed_{stage}.json", closed)
    return put(folder, stage, {"previous": last, "open": fingerprint(root, opened), "closed": digest(Path(closed_root) / f"closed_{stage}.json"),
                               "folder": PurePosixPath(records).as_posix(), "launches": len(found["marks"]), "last_mark": found["marks"][-1], "marks": list(marks), **{k: found[k] for k in ("replaced", "missing", "skipped")}})


def seal_forecasts(root, folder, closed_root, part):
    done, last = chain(folder, "forecasts")
    unchanged(root, done)
    closed = closed_files(closed_root, done, "after")
    same(closed_root, done["before"]["closed"] | closed, "закрытая часть")
    apart(root, done["before"]["closed"] | secret_files(closed, done["after"]["open"]), whole_plan(root, closed_root, done["before"]))
    names = sorted(p.name for p in (Path(root) / part).iterdir())
    need([Path(n).stem for n in names] == done["before"]["variants"], f"прогнозы не по объявленному списку вариантов: {names}")
    want = {}
    for n in done["after"]["open"]:
        if n != LOSSES:
            opened = load(Path(root) / n)
            want[opened["record"]] = {*views96.OPEN_VIEWS[views96.registry(opened)], *LOSS_VIEWS}, sum(e["kind"] == "request" for e in opened["events"])
    for n in names:
        found = load(Path(root) / part / n)
        need(found.keys() == want.keys() and all(found[r].keys() == views and all(answers(x, size) for x in found[r].values()) for r, (views, size) in want.items()),
             f"прогнозы {n}: записи, представления или число ответов не те, что в открытой части")
    return put(folder, "forecasts", {"previous": last, "files": fingerprint(root, [f"{part}/{n}" for n in names])})


def answers(x, size):
    """Строка ответов: по два знака на запрос, каждый ответ непустое множество фаз (1-63)."""
    return type(x) is str and re.fullmatch("[0-9a-f]*", x) is not None and len(x) == 2 * size and all(1 <= m <= 63 for m in bytes.fromhex(x))


# ---------- Вскрытие ----------
def check_rows(opened, closed, parts):
    """Каждой открытой строке названных частей отвечает ровно одна закрытая с тем же отпечатком, других строк нет."""
    want, have = {r["row"]: r["commit"] for r in opened if r["part"] in parts}, {s["row"]: commit(s) for s in closed}
    need(len(have) == len(closed) and want.keys() == have.keys(), "закрытые строки не те, что нужны на этом шаге")
    wrong = [k for k in want if want[k] != have[k]]
    need(not wrong, f"закрытые строки не совпали с объявленным отпечатком: {wrong[:5]}")


def check_origin(root, open_plan, origin, keeper):
    """План получен из числа хранителя, отпечаток которого объявлен заранее, и числа другой стороны."""
    need(sha256((keeper or "").encode()).hexdigest() == origin["keeper_sha256"], "число хранителя не то, чей отпечаток объявлен")
    need(sha256(dump(build(joint(keeper, origin["other"]))[0])).hexdigest() == digest(Path(root) / open_plan), "план построен не из объявленных чисел")


def open_closed(root, folder, closed_root, closed_plan, published, stage="opened", keeper=None):
    """Вскрытие: единственный вход подсчёта. keeper: число хранителя, раскрывается при вскрытии части 4."""
    done, last = chain(folder, stage)
    need(list(published) == [digest(Path(folder) / f"{s}.json") for s in PUBLISHED[stage]], "ведомости отличаются от опубликованных отпечатков")
    unchanged(root, done)
    same(closed_root, done["before"]["closed"] | closed_files(closed_root, done, AFTER[stage]), "закрытая часть")
    need(closed_plan in done["before"]["closed"], "закрытый план не входит в запечатанную часть")
    if stage == "opened4":
        check_origin(root, done["before"]["open_plan"], done["before"]["origin"], keeper)
    check_rows(load(Path(root) / done["before"]["open_plan"])["rows"], load(inside(closed_root, closed_plan))["rows"], PLAN_PARTS[stage])
    return put(folder, stage, {"previous": last, "closed_plan": closed_plan})


def admit_part4(root, folder, counts):
    """counts: числа, посчитанные score96.admission по запечатанному. Полноту части 3 и порядок печатей эта функция берёт из ведомостей сама."""
    done, last = chain(folder, "part4")
    unchanged(root, done)
    part = {r["block"]: r["part"] for r in load(Path(root) / done["before"]["open_plan"])["rows"]}
    counts = {**counts, "checks": {**counts["checks"], "part3_complete": all(part[b] != 3 for b in done["after"]["missing"]), "forecasts_before_opening": "forecasts" in done}}
    why = decide96.gate(counts)
    need(not why, "; ".join(why))
    return put(folder, "part4", {"previous": last, "counts": counts})


def split(body, opened):
    """Закрытый план или ответы на плановых отметках ({строка: ответы}) двумя частями: части 1-3 и часть 4."""
    part = {r["row"]: r["part"] for r in opened["rows"]}
    if "rows" in body:
        return [{"format": body["format"], "rows": [s for s in body["rows"] if part[s["row"]] in parts]} for parts in ({1, 2, 3}, {4})]
    return [{n: x for n, x in body.items() if part[int(n)] in parts} for parts in ({1, 2, 3}, {4})]


def state(root, folder, closed_root, records):
    """Состояние сбора без печати: что негодно и почему, что ещё записать. Вызывается между запусками: запуск без записи считается негодным."""
    stage = "after4" if (Path(folder) / "part4.json").exists() else "after"
    done, last = chain(folder, stage)
    running(done["before"]["files"])
    found = collect(load(Path(root) / done["before"]["open_plan"]), Path(closed_root) / records, PLAN_PARTS[stage], last if stage == "after4" else digest(Path(folder) / "before.json"))
    return {"принято записей": len(found["good"]), "негодные строки": found["bad"], "замены": found["replaced"], "негодные запасные": found["skipped"],
            "записать запасные блоки": found["waiting"], "не закончены блоки": found["unfinished"], "не начато блоков": len(found["left"]),
            "запусков": len(found["marks"]), "отметка журнала": found["marks"][-1] if found["marks"] else None}


def main(argv):
    step, a = argv[0], argv[1:]
    number = lambda x: Path(x[1:]).read_text(encoding="utf-8").strip() if x.startswith("@") else x
    try:
        if step == "split":
            for path, body in zip(a[2:], split(load(a[0]), load(a[1])), strict=True):
                Path(path).write_text(json.dumps(body, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        elif step == "before":
            print(seal_before(a[0], a[1], a[2], load(a[3]), number(a[4])))
        elif step == "check":
            print(json.dumps(state(*a), ensure_ascii=False, indent=1))
        elif step in ("after", "after4"):
            print(seal_after(*a[:4], step, "incomplete" in a[4:], [x for x in a[4:] if x != "incomplete"]))
        elif step == "forecasts":
            print(seal_forecasts(*a))
        elif step == "opened":
            print(open_closed(*a[:4], a[4:]))
        elif step == "opened4":
            print(open_closed(*a[:4], a[5:], step, number(a[4])))
        elif step == "part4":
            import score96                                              # счётчики нельзя вписать вручную: их считает программа
            print(admit_part4(a[0], a[1], score96.admission(*a)))
        else:
            raise SystemExit(__doc__)
    except Refused as e:
        print("отказ:", e)
        return 2
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.modules["seal96"] = sys.modules["__main__"]                     # score96 обязана пользоваться этим же модулем, а не второй его копией
    sys.exit(main(sys.argv[1:]))
