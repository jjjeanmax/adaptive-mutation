"""Сквозная проверка программ на искусственных записях. Ничего не собирает, стенд не нужен, это не результат опыта.

    python run_all96.py                               без вариантов: их ответы заменены придуманными, шаги с вариантами пропущены
    python run_all96.py КОПИЯ_MAIN МЕСТА.json         с готовыми модулями вариантов (см. closure96.py)

План: пробный, целиком. Записи: 33 строки технической пробы по другому плану, по два блока частей 1 и 2, все пары части 3, все запуски части 4.
Одна пара части 3 испорчена и заменена запасной. Шаги идут в том же порядке, что при сборе: проба, печать, запуски с журналом, отбор записей,
прогнозы, вскрытие, счёт, допуск части 4. Прогнозы на копиях с потерями построены для одной записи части 1 и первых записей блоков части 2, у остальных
на их месте стоят ответы без потерь: полный расчёт долгий и порядка шагов не проверяет. Код возврата 0: все шаги прошли.
"""
import contextlib
import copy
import hashlib
import io
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import adapt96
import closure96
import cues96
import decide96
import plan96
import predict96
import record96
import rules96
import score96
import seal96
import views96
from script96 import timeline

NAMES, ALL, FALLEN = tuple(closure96.VARIANTS), rules96.ALL, []
KEEPER, OTHER, PROBE = (hashlib.sha256(f"collection96-run-all-{x}".encode()).hexdigest() for x in ("keeper", "other", "probe"))
START = time.time()


def step(name, ok, note=""):
    print(f"{time.time() - START:6.1f} с  {'да ' if ok else 'НЕТ'}  {name}" + (f": {note}" if note != "" else ""), flush=True)
    FALLEN.extend([] if ok else [name])


def refused(f, *args):
    """Текст отказа печати или None."""
    try:
        f(*args)
    except seal96.Refused as e:
        return str(e)


def printed(argv, program=score96):
    """Код возврата и вывод score96.py или seal96.py."""
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = program.main([str(x) for x in argv])
    return code, text.getvalue()


def launch(plan, folder, parts, start, records, last=None):
    """Запуски по порядку: строка журнала с отпечатком предыдущей записи, затем запись с этим номером. Возвращает имя последней папки."""
    folder.mkdir(exist_ok=True)
    for opened, closed, r, s in records:
        record96.save(folder / opened["record"], opened, {**closed, "launch": seal96.note_launch(plan, folder, parts, start, r["row"], last)}, r, s)
        last = opened["record"]
    return last


def codes(record):
    return sorted({b["code"] for b in record96.validate(*record)})


def invented(rows):
    """Придуманные ответы: {3} получают учебная работа mixed в чётных блоках и обе работы drill, остальные все фазы. Только чтобы пройти шаги без вариантов."""
    three = lambda r, s, k: r["cell"].get("case") == "drill" or r["cell"].get("case") == "mixed" and not int(r["block"][-1]) % 2 and s["purpose"][k] == "training"
    return {str(r["row"]): {name: dict.fromkeys(NAMES, bytes([8 if three(r, s, int(name[0])) else ALL] * len(requests)).hex())
                            for name, (requests, _) in predict96.lanes(r, s, timeline(r, s)).items()} for r, s in rows}


def spoiled(records):
    """Порча одной записи: каждая обязана быть найдена."""
    base = next(x for x in records if x[2]["cell"].get("timing") == "free80")
    a, b, d = (copy.deepcopy(base) for _ in range(3))
    next(e for e in a[0]["events"] if e["kind"] == "receipt")["src_ns"] -= 200_000
    step("сдвиг квитанции на 0,2 мс у источника найден", "R11_ORIGIN" in codes(a), codes(a))
    next(e for e in b[0]["events"] if e["kind"] == "receipt")["t_ns"] -= 10_000_000
    step("квитанция раньше обслуживания найдена", "R11_CAUSE" in codes(b), codes(b))
    d[0]["events"] = [e for e in d[0]["events"] if e["kind"] != "decision"]
    step("потерянное решение у наблюдателя найдено", "R12_RECEIPT_UNKNOWN" in codes(d), codes(d))
    r, s = base[2:]
    for how, name in (({"delay_ms": None}, "решение не выдано"), ({"delivered": False}, "решение выдано и до исполнителей не дошло")):
        late = record96.simulate(r, s, timeline(r, s), 3, **how)
        told = record96.margin(*late)
        step(f"{name}: запись принята, случай считается опозданием", not record96.validate(*late, r, s) and {(m["verdict"], m["delivered"]) for m in told} == {("late", False)})


def signs(records):
    """Представления части 3, combine и правила без исполнения: сколько работ названо верно по одному признаку."""
    right, choices, n = dict.fromkeys(views96.VIEWS["assignment"], 0), set(), 0
    for opened, closed, row, sealed in records:
        told = views96.sealed_signs(closed, sealed)
        truth = score96.truth(closed, sealed)
        targets = [[r["ref"] for r in x if r["stage"] == "sealed"][-1] for x in score96.labels(closed)]
        n += 2
        for view in right:
            events = views96.build(opened, told, view)["events"]
            for ref in targets:
                q = next(e for e in events if e["ref"] == ref and e["kind"] == "request")
                p = rules96.packet(events, q["obs_seq"] - 1, {})
                answer = rules96.combine(ALL, rules96.said(p, q["session"]))
                right[view] += (truth[ref] > 0) == (answer != ALL and not answer & 1) and answer != ALL
                if view == "timely":
                    choices.add(rules96.decide("phase", p) == rules96.decide("direct", p) is not None)
    return n, right, choices, 2 * sum(s["sign"]["wrong"] for *_, s in records)


def main(argv):
    opened, sealed = plan96.build(plan96.joint(KEEPER, OTHER))
    step("пробный план принят", not plan96.check(opened, sealed), f"строк {len(opened['rows'])}")
    bad = copy.deepcopy(opened)
    bad["rows"][300]["cell"]["purpose"] = sealed["rows"][300]["purpose"]
    step("назначение в открытой части найдено", bool(plan96.check(bad, sealed)), list(plan96.check(bad, sealed)))

    lost = next(r["block"] for r in opened["rows"] if r["part"] == 3 and r["cell"]["timing"] == "free20")     # эту пару испортим, её заменит запасная
    spare = plan96.substitute(opened, {lost: "проба"})[0]["by"]
    pairs = [(r, s) for r, s in zip(opened["rows"], sealed["rows"]) if r["block"] in (spare, "w1.p1.001", "w1.p1.003", "w1.p2.001", "w1.p2.003") or r["part"] > 2 and not r["reserve"]]
    if len(argv) == 2:
        fac, schema = closure96.load(argv[0], json.loads(Path(argv[1]).read_text(encoding="utf-8"))), adapt96.Schema(str(Path(argv[0]) / closure96.LAB))
        planned = predict96.answers(fac, {"rows": [r for r, _ in pairs]}, {"rows": [s for _, s in pairs]}, {1, 2, 3, 4})
        golden = json.loads((HERE / "golden96.json").read_text(encoding="utf-8"))
        step("контрольный набор вариантов совпал", predict96.golden(fac) == golden, f"вариантов {len(fac)}")
    else:
        fac, planned = None, invented(pairs)
        print("          ПРОПУЩЕНО: каталог вариантов не передан, ответы вариантов ниже придуманы")

    records = []
    for r, s in pairs:
        got = planned[str(r["row"])]
        masks = tuple(bytes.fromhex(got[str(k)][decide96.VARIANT])[-2] for k in (0, 1))
        records.append((*record96.simulate(r, s, timeline(r, s), r["row"], masks=masks), r, s))
    early, last = [x for x in records if x[2]["part"] < 4 and x[2]["block"] != lost], [x for x in records if x[2]["part"] == 4]
    broken = [x[2]["row"] for x in records if record96.validate(*x)]
    step("искусственные записи приняты", not broken, f"{len(records) - len(broken)} из {len(records)}")
    spoiled(early)

    n, right, same, false = signs([x for x in early if x[2]["part"] == 3])
    step("признак: вовремя верны все, ложный неверен ровно в своих парах, без признака и поздний не дают ничего",
         right["timely"] == n and right["wrong"] == n - false and right["none"] == right["late"] == right["stale"] == 0, f"{right} из {n}")
    step("признак «учебная» у одной работы: phase и direct выбирают одну", same == {True})

    if fac:                                                    # прогнозы строятся только по открытым журналам
        some = {x[0]["record"]: x[3]["seeds"]["loss"] for x in early if x[2]["row"] == early[0][2]["row"] or x[2]["part"] == 2 and x[2]["position"] == 1}
        found = {v: {o["record"]: adapt96.pack(o, adapt96.forecast(o, schema, f, some.get(o["record"]))) for o, *_ in early} for v, f in fac.items()}
        step("ответы контроллера части 4 воспроизведены", all(score96.controller_agrees(o, c, schema, fac[decide96.VARIANT]) for o, c, *_ in last[::16]), f"записей {len(last[::16])}")
    else:
        found = {v: {o["record"]: dict.fromkeys(views96.OPEN_VIEWS[views96.registry(o)], bytes([ALL] * len(adapt96.asked(o))).hex()) for o, *_ in early} for v in NAMES}
    for by in found.values():
        for o, *_ in early:
            got = by[o["record"]]
            by[o["record"]] = dict.fromkeys(seal96.LOSS_VIEWS, got[views96.OPEN_VIEWS[views96.registry(o)][-1]]) | got

    with tempfile.TemporaryDirectory() as place:
        root, box, seals = (Path(place) / n for n in ("root", "box", "seals"))
        for d in (root / "open", box, seals):
            d.mkdir(parents=True)
        programs = sorted(p.name for p in HERE.glob("*96*") if p.suffix in (".py", ".md"))
        needed = {k: sorted(v) for k, v in seal96.REQUIRED.items()}
        for name in {*programs, *(n for names in needed.values() for n in names)}:
            shutil.copy(HERE / name, root / name)
        (root / "plan_open.json").write_bytes(plan96.dump(opened))
        for name, body in zip(("sealed_123.json", "sealed_4.json"), seal96.split(sealed, opened)):
            (box / name).write_bytes(plan96.dump(body))
        (box / "plan_sealed.json").write_bytes(plan96.dump(sealed))
        for name, body in zip(("answers_123.json", "answers_4.json"), seal96.split(invented(list(zip(opened["rows"], sealed["rows"]))) | planned, opened)):      # у незаписанных строк ответы придуманы
            (box / name).write_text(json.dumps(body), encoding="utf-8")
        spec = {"files": {**needed, "plan": ["plan_open.json"], "programs": [p for p in programs if p.endswith(".py")], "probe": ["probe.json"]}, "open_plan": "plan_open.json",
                "variants": list(NAMES), "closed": ["plan_sealed.json", "sealed_123.json", "sealed_4.json", "answers_123.json", "answers_4.json"],
                "origin": {"keeper_sha256": hashlib.sha256(KEEPER.encode()).hexdigest(), "other": OTHER}}
        trial, hidden = plan96.build(PROBE)                              # проба идёт по другому плану: по этому заранее ничего не видно
        (box / "probe").mkdir()
        (box / "probe_plan.json").write_bytes(plan96.dump(trial))
        chosen = set(plan96.probe_rows(trial))
        for r, s in zip(trial["rows"], hidden["rows"]):
            if r["row"] in chosen:
                x = (*record96.simulate(r, s, timeline(r, s), r["row"]), r, s)
                record96.save(box / "probe" / x[0]["record"], *x)
        why = refused(seal96.seal_forecasts, root, seals, box, "forecasts")
        step("прогнозы раньше печати до сбора: отказ", why is not None, why)
        code, text = printed(["probe", box / "probe", box / "probe_plan.json", root / "probe.json"])
        step("техническая проба пройдена", code == 0 and seal96.load(root / "probe.json")["passed"], text.strip())
        marks = [seal96.seal_before(root, seals, box, spec, KEEPER)]

        ill = [copy.deepcopy(x) for x in records if x[2]["block"] == lost]
        ill[0][0]["events"].remove(next(e for e in ill[0][0]["events"] if e["kind"] == "receipt"))
        main_runs, spares = ([x for x in early + ill if x[2]["reserve"] is k] for k in (False, True))
        first = {1, 2, 3}
        last_run = launch(opened, box / "first", first, marks[0], sorted(main_runs, key=lambda x: x[2]["row"]))      # все запуски лежат у хранителя, негодные тоже
        tail = seal96.state(root, seals, box, "first")["отметка журнала"]                                            # её публикуют по ходу сбора
        why = refused(seal96.seal_after, root, seals, box, "first")
        step("сбор не закончен: отказ, запасная пара названа", why is not None and spare in why, why)
        launch(opened, box / "first", first, marks[0], spares, last_run)
        why = refused(seal96.seal_after, root, seals, box, "first", "after", True, ["0" * 64])
        step("опубликованной отметки в журнале запусков нет: отказ", why is not None, why)
        marks.append(seal96.seal_after(root, seals, box, "first", incomplete=True, marks=[tail]))
        after = seal96.load(seals / "after.json")
        swap = [x for x in after["replaced"] if x["by"]]
        step("испорченная пара заменена запасной, выбор и причина в ведомости", [(x["block"], x["by"]) for x in swap] == [(lost, spare)] and len(after["open"]) == len(early) + 1, swap)      # и losses.json
        step("незаписанные блоки названы недостающими", len(after["missing"]) == 24 + 48 - 4, len(after["missing"]))
        why = refused(seal96.open_closed, root, seals, box, "sealed_123.json", marks)
        step("вскрытие раньше прогнозов: отказ", why is not None, why)
        (root / "forecasts").mkdir()
        for v in NAMES:
            (root / "forecasts" / f"{v}.json").write_text(json.dumps(found[v]), encoding="utf-8")
        marks.append(seal96.seal_forecasts(root, seals, box, "forecasts"))
        why = refused(seal96.evidence, root, seals, box, "opened")
        step("счёт до вскрытия: отказ", why is not None, why)
        seal96.open_closed(root, seals, box, "sealed_123.json", marks)
        (seals / "forecasts.json").rename(box / "aside.json")            # ведомость убрана, прогнозы пробуют запечатать заново
        why = refused(seal96.seal_forecasts, root, seals, box, "forecasts")
        (box / "aside.json").rename(seals / "forecasts.json")
        step("прогнозы после вскрытия: отказ", why is not None, why)

        away = [(n, (box / n).rename(box / f"aside_{n}")) for n in ("plan_sealed.json", "sealed_4.json", "answers_4.json")]      # этих файлов у другой стороны ещё нет
        code, text = printed(["first", root, seals, box, "first", "sealed_123.json", "answers_123.json"])
        for name, path in away:
            path.rename(box / name)
        body = lambda name: json.JSONDecoder().raw_decode(text, text.index(f"{name}\n{{") + len(name) + 1)[0]
        cues, numbers, heads = body("подсказки"), body("числа"), [i for i, x in enumerate(text.splitlines()) if x.startswith("| ---")]
        step("подсказки напечатаны до таблиц, таблицы частей 1-3 построены", not code and len(heads) > 15 and "no_cue_alarm" in "".join(text.splitlines()[:heads[0]]), f"таблиц {len(heads)}")
        step("счёт называет замену и файлы, которых у другой стороны нет", [(x["block"], x["by"]) for x in numbers["replaced"] if x["by"]] == [(lost, spare)] and numbers["records_accepted"]
             and sorted(numbers["закрытые файлы, которых здесь нет"]) == sorted(n for n, _ in away))
        if fac:
            print("          ответы на записанных отметках совпали с плановыми:", {v: f"{a} из {b}" for v, (a, b) in numbers["совпало с ответами на плановых отметках"].items()})
        step("подсказок не найдено", cues["no_cue_alarm"], f"пар {cues['подсказки']['pairs']}, p {cues['подсказки']['p']}")
        step("смена работы до сообщения реестра не видна", not cues["подсказки о смене работы"]["alarm"], f"пар {cues['подсказки о смене работы']['pairs']}")
        where = root, seals, box, "first", "plan_sealed.json", "answers_4.json"
        counts = score96.admission(*where)
        step("условия части 4 посчитаны по записям", counts["free80"] == {"pairs": 48, "late": 0} and counts["differing"]["sequences"] == 32, {k: counts[k] for k in ("free80", "differing")})      # differing запуску не мешает
        why = refused(seal96.admit_part4, root, seals, {**counts, "free80": {"pairs": 48, "late": 2}})
        step("два опоздания из 48: часть 4 не запускается", why is not None, why)
        code, text = printed(["part4", *where], seal96)
        step("часть 4 допущена программой", code == 0 and seal96.load(seals / "part4.json")["counts"]["checks"] == dict.fromkeys(decide96.CHECKS, True), text.strip())
        marks.append(text.strip())
        launch(opened, box / "fourth", {4}, marks[-1], last)
        marks.append(seal96.seal_after(root, seals, box, "fourth", "after4"))
        why = refused(seal96.open_closed, root, seals, box, "sealed_4.json", marks, "opened4", OTHER)
        step("вскрытие части 4 с другим числом хранителя: отказ", why is not None, why)
        seal96.open_closed(root, seals, box, "sealed_4.json", marks, "opened4", KEEPER)
        last = score96.taken(box / "fourth", seal96.evidence(root, seals, box, "opened4")["after4"])
        step("вся цепочка печатей пройдена", sorted(p.stem for p in seals.iterdir()) == sorted(seal96.STAGES))
        if fac:
            code, text = printed(["part4", root, seals, box, "fourth", box / "runs.json", *argv])
            runs = seal96.load(box / "runs.json")
            step("счёт части 4 по записям тот же, что из командной строки, ответы контроллера воспроизведены", not code and runs == {"sequences": json.loads(json.dumps(score96.sequences(last))), "same_histories_alarm": False,
                 "controller": [len(last)] * 2}, runs["controller"])

    cues = cues96.check_same([(o, row, s) for o, _, row, s in last])
    step("в drill и usual назначение по истории не узнаётся", not cues["alarm"], f"блоков {cues['pairs']}, p {cues['p']}")
    print("Данные искусственные. Расчёт выбора, исхода у этих строк нет:", score96.choices(last)["choices"], "Измерено:", score96.three(last)["three"], sep="\n")
    runs = score96.sequences(last)
    result, same, effect = decide96.phase_helps(runs), decide96.registration_helps(runs), decide96.by_rule(runs)
    step("потери правил посчитаны", [result["direct"]["main"]["sequences"], same["named - direct"]["main"]["sequences"]] == [32, 32],
         ", ".join([*(f"phase - {k} {result[k]['main']['loss']}" for k in decide96.OTHERS), *(f"{k} {x['main']['loss']}" for k, x in same.items() if k != "registration_helps")]) + ". Данные искусственные")
    both = lambda rule, key: sum(effect[case, rule][key] for case in plan96.P4_SAME)
    step("истории одинаковы: цель достигнута без смены 64 раза из 64, при смене наугад 32, при верном назначении 0", [both(r, "goal") for r in ("control", "direct", "phase", "named")] == [64, 32, 32, 0]
         and [both(r, "routine_lost") for r in ("control", "direct", "phase", "named")] == [0, 32, 32, 0] and not any(x["late"] for x in effect.values()), {f"{c}, {r}": x for (c, r), x in effect.items()})
    print("ИТОГ:", "все шаги прошли" if not FALLEN else "не прошли: " + "; ".join(FALLEN))
    return 1 if FALLEN else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(sys.argv[1:]))
