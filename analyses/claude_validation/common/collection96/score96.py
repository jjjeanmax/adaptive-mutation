"""Подсчёт по принятым записям после вскрытия: прогнозы, которые уже запечатаны, соединяются с закрытыми журналами.

    python score96.py first  КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ЗАПИСИ ПЛАН_ЗАКР ОТВЕТЫ                             части 1-3, после вскрытия
    python score96.py part4  КОРЕНЬ ВЕДОМОСТИ ЗАКР_КОРЕНЬ ЗАПИСИ РЕЗУЛЬТАТ.json КОПИЯ_MAIN МЕСТА.json    часть 4: исходы для decide96.py loss
    python score96.py probe  ПАПКА ПЛАН_ПРОБЫ_ОТКР РЕЗУЛЬТАТ.json                                        техническая проба, код 0: пройдена

ЗАПИСИ, ПЛАН_ЗАКР и ОТВЕТЫ (ответы на плановых отметках) названы относительно закрытого корня. Без ведомости о вскрытии или при изменённом
файле счёта нет (seal96.evidence). Берутся только записи, принятые ведомостью. Команде first хватает строк частей 1-3 закрытого плана и ответов
на них: по ответам части 4 было бы видно её назначение. Файлы, которых у другой стороны ещё нет, названы в выводе. Сначала печатается
проверка на подсказки, потом таблицы. Их строит predict96.report, та же программа, что и до сбора: разница только в том, откуда взяты ответы.
Условия запуска части 4 считает admission, её вызывает seal96.py part4.

В части 4 отдельно печатаются измеренный исход (правило исполнялось) и расчёт выбора по тем же записям (choices): у правил last и count есть
только выбор. Исход не исполненного правила не приписывается, исход другого случая тоже. У исполненных правил три итога показаны отдельно
(three): та ли работа названа, отказала ли служба в решающем чтении, дошла ли запись до получателя к сроку.

Запись с поздним сообщением реестра или с поздним приёмом у получателя не отбрасывается: таблицы delivery и outcome_times показывают, сколько
шли сообщения, какие из них опоздали и сколько записей пришло к получателю поздно.

Границы. Этап записан у каждого запроса до отправки, поэтому первый запрос нового этапа входит в новый этап, и с отметкой перехода его время
не сравнивается. В клетках времени нижняя граница включена. Равные отметки решения и использования дают «не определено». Срок исхода включён.
"""
import hashlib
import json
import sys
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import groupby, product
from pathlib import Path, PurePosixPath
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adapt96
import closure96
import cues96
import decide96
import predict96
import record96
import rules96
import seal96
import views96
from plan96 import P4_RULES, dump, probe_rows
from predict96 import MAIN, excluded, right, table
from record96 import EXECUTORS, MS
from script96 import DEADLINE_MS, timeline

AGE_MS, NUMBER = (500, 1000, 2000, 4000), (3, 11, 21, 49)      # границы клеток, заданы до сбора; 49: первый запрос сверх глубины истории 48
AGES, NUMBERS = ("до 0,5 с", "0,5-1 с", "1-2 с", "2-4 с", "от 4 с"), ("1-2", "3-10", "11-20", "21-48", "от 49")


def labels(closed):
    """По исполнителям: отметки запросов в порядке отправки."""
    return [[r for r in closed["journals"][name] if r["event"] == "label"] for name in EXECUTORS]


def truth(closed, sealed_row):
    """{ref: верная фаза}. В части 3 она известна только у решающего запроса и после вскрытия."""
    out, target = {}, {w["slot"]: w.get("target_stage") for w in sealed_row["work"]}
    for slot, rows in enumerate(labels(closed)):
        out |= {r["ref"]: r["stage"] for r in rows if r["stage"] != "sealed"}
        if hidden := [r["ref"] for r in rows if r["stage"] == "sealed"]:
            out[hidden[-1]] = target[slot]
    return out


def lanes(answers, closed, sealed_row):
    """Прогнозы одной записи в том же строении, что у predict96.answers. answers: {вариант: {вид: {ref: множество фаз}}}."""
    out = {}
    for slot, rows in enumerate(labels(closed)):
        base = next(k for k in ("full", "hidden", "none") if k in next(iter(answers.values())))
        out[str(slot)] = {v: bytes(a[base][r["ref"]] for r in rows).hex() for v, a in answers.items()}
        work = [w for w in sealed_row["work"] if w["slot"] == slot][-1]
        if work.get("new_after_pause"):
            out[f"{slot} new"] = {v: bytes(a["timely"][r["ref"]] for r in rows if r["work"] == work["name"]).hex() for v, a in answers.items()}
    return out


def agreement(planned, live):
    """Сколько ответов на записанных отметках совпало с ответами на плановых: {вариант: [совпало, всего]}."""
    out = defaultdict(lambda: [0, 0])
    for row, by_lane in live.items():
        for lane, by in by_lane.items():
            for v, x in by.items():
                a, b = bytes.fromhex(x), bytes.fromhex(planned[row][lane][v])
                out[v][0] += sum(p == q for p, q in zip(a, b, strict=True))
                out[v][1] += len(a)
    return dict(out)


def by_age(rows, sent_ms=None):
    """Клетки «время от начала этапа x номер запроса» и первые два запроса после перехода, учебная программа части 1.

    rows: часть 1 из predict96.joined; sent_ms: {строка плана: моменты отправки по исполнителям}, без него берутся плановые.
    Время полное, вместе с редкими паузами: его и видят варианты."""
    cells, first = defaultdict(Counter), defaultdict(Counter)
    for row, s, line, got in rows:
        slot = s["role"].index("studied")
        requests = line["executors"][slot]["requests"]
        at = sent_ms[row["row"]][slot] if sent_ms else [r["at_ms"] for r in requests]
        for stage, group in groupby(range(len(requests)), key=lambda i: requests[i]["stage"]):
            ids = list(group)
            for n, i in enumerate(ids, 1):
                for v in MAIN:
                    m = got[str(slot)][v][i]
                    mark = {"n": 1, "correct": right(m, stage), "excluded": excluded(m, stage)}
                    cells[v, bisect_right(AGE_MS, at[i] - at[ids[0]]), bisect_right(NUMBER, n)].update(mark)
                    if n < 3 and stage > 1:
                        first[v, n, stage].update(mark)
    show = lambda c: f"{c['correct']} / {c['excluded']} из {c['n']}" if c["n"] else "-"
    return {"age": table(["Вариант", "от начала этапа", *(f"запросы {x}" for x in NUMBERS)], [[v, a, *(show(cells[v, i, j]) for j in range(5))] for v in MAIN for i, a in enumerate(AGES)]),
            "first two": table(["Вариант", "запрос нового этапа", *(f"q{q}" for q in range(2, 6))],
                               [[v, ("первый", "второй")[n - 1], *(show(first[v, n, q]) for q in range(2, 6))] for v in MAIN for n in (1, 2)])}


def losses(found, records):
    """Потери: верные и исключённые ответы, отдельно там, где потеряна квитанция смены ключа. found: {вариант: {record: {вид: ответы}}}.

    Ответы пяти масок сложены: это копии тех же записей, числа записей они не увеличивают."""
    out = defaultdict(Counter)
    for opened, closed, row, sealed in records:
        right_phase = truth(closed, sealed)
        for v, by in found.items():
            for name, got in by[opened["record"]].items():
                key = False
                if name == "first":
                    name = "первая квитанция исполнителя"
                elif "|" in name:
                    kind, rate, n = name.split("|")
                    mask = {"kind": kind, "rate": float(rate), "n": int(n)}
                    key = views96.key_receipt_lost(opened["events"], views96.lost(opened["events"], mask, sealed["seeds"]["loss"]))
                    name = f"{kind} {rate}"
                elif name not in ("full", "hidden", "none"):
                    continue
                else:
                    name = "без потерь"
                out[row["part"], name, key, v].update({"n": len(right_phase), "correct": sum(right(got[r], q) for r, q in right_phase.items()),
                                          "excluded": sum(excluded(got[r], q) for r, q in right_phase.items())})
    return {"losses": table(["Часть", "Потери", "потеряна квитанция смены ключа", "Вариант", "ответов", "верных", "исключений"],
                            [[part, name, "да" if key else "нет", v, c["n"], c["correct"], c["excluded"]] for (part, name, key, v), c in sorted(out.items())])}


def in_time(records, part=3):
    """Момент выдачи решения отдельно у каждого исполнителя и отдельно для того, кто начал первым, и для второго.

    Часть 3: решения выданы без назначения, его содержимое закрыто до вскрытия. Часть 4: по правилам; при named назначение известно до решения."""
    groups = defaultdict(list)
    for opened, closed, row, _ in records:
        if row["part"] == part:
            for m in record96.margin(opened, closed):
                groups[row["cell"]["timing"] if part == 3 else row["rule"], m["slot"] != row["first"], m["slot"]].append(m)
    out = []
    for (timing, second, slot), items in sorted(groups.items()):
        n, delay = Counter(m["verdict"] for m in items), [m["latency_ns"] / MS for m in items if m["latency_ns"] is not None]
        spare = [m["received"]["margin_ns"] / MS for m in items if m["received"]["margin_ns"] is not None]
        show = lambda v, f: f"{median(v):.3f} / {f(v):.3f}" if v else "-"
        out.append([timing, "второй" if second else "первый", slot, len(items), *(n[k] for k in ("timely", "undetermined", "late", "no_use")), sum(not m["delivered"] for m in items),
                    sum(m["state"] == record96.TIMED_OUT for m in items), show(delay, max), show(spare, min)])
    return {"in time": table(["Режим" if part == 3 else "Правило", "по порядку", "исполнитель", "работ", "вовремя", "не определено", "поздно", "без использования",
                              "решение не дошло", "ожидание кончилось раньше", "от опорной записи до получения, мс: медиана / наибольшее", "запас, мс: медиана / наименьший"], out)}


def late_pairs(records, timing="free80"):
    """Пары режима, у которых хотя бы одно из четырёх решений не получено вовремя."""
    pairs = defaultdict(list)
    for opened, closed, row, _ in records:
        if row["cell"].get("timing") == timing:
            pairs[row["block"]] += [m["verdict"] for m in record96.margin(opened, closed)]
    return {"pairs": len(pairs), "late": sum(not decide96.pair_in_time(v) for v in pairs.values())}


def order(records):
    """Сколько пар событий, от порядка которых зависит вывод, осталось без порядка, и итог по времени при двух подсчётах неопределённых случаев.

    Смена, которую служба не исполнила, запись не портит: защита не сработала, и случай считается опозданием."""
    idle = sum(e["kind"] == "decision" and e["act"] == "switch" and all(r.get("cause") != e["ref"] for r in closed["journals"]["service"]) for opened, closed, *_ in records for e in opened["events"])
    unknown = [sum(x["matters"] for x in record96.order_unknown(opened, closed)) for opened, closed, *_ in records]
    return {"записей": len(unknown), "из них с неопределённым важным порядком": sum(n > 0 for n in unknown), "таких пар событий": sum(unknown), "решений о смене без новой версии": idle} | record96.two_ways([x[:2] for x in records if x[2]["part"] > 2])


def without_basis(opened, closed, sealed_row):
    """Часть 2: запросы новой работы до второго сообщения о ней. При позднем сообщении о них ещё ничего не известно."""
    new = {w["name"] for w in sealed_row["work"] if w.get("new_after_pause")}
    own = {r["ref"] for rows in labels(closed) for r in rows if r["work"] in new}
    told = [e["t_ns"] for e in opened["events"] if e["kind"] == "work_start"]              # о фоновой работе приходит только work_continue
    return sum(e["kind"] == "request" and e["ref"] in own and e["t_ns"] < told[-1] for e in opened["events"]) if told else 0


def since(found, records):
    """Часть 2, новые работы: predict96.two_clocks по записанным моментам. Другой запрос виден с его приходом, другой только исход с приходом
    результата. Моментом ответа считается приход запроса, на который он дан; сколько ответ вычислялся, сюда не входит."""
    items = []
    for opened, closed, row, sealed in records:
        if row["part"] == 2 and sealed["work"][1].get("new_after_pause"):
            slot, at, k, other, *_ = predict96.parting(row, sealed)
            own, t = labels(closed)[slot], {(e["kind"], e["ref"]): e["t_ns"] / MS for e in opened["events"]}
            seen, told = t["request" if other else "result", own[k]["ref"]], [e["t_ns"] / MS for e in opened["events"] if e["kind"] == "work_start"]
            items += [(row["cell"]["move"], view, v, [(t["request", r["ref"]], right(by[opened["record"]][view][r["ref"]], r["stage"])) for r in own[at:]], seen, start)
                      for v, by in found.items() for view, start in zip(("timely", "late", "hidden"), (*told, None))]
    return predict96.two_clocks(items)


def delivery(records):
    """Сообщения реестров: время от отправки у источника до приёма у наблюдателя и сколько из них пришло раньше того, что должно опережать первое.

    Часть 2: первый запрос проверяемого исполнителя после паузы. Часть 3: решающий запрос того же исполнителя. Часть 4: опорная запись решения, а
    если решения не было, решающий запрос. Опоздавшее первое сообщение остаётся в записи: вид «вовремя» для неё не выполнен, правила о нём не знают."""
    out = defaultdict(lambda: [[], 0])
    for opened, closed, row, sealed in records:
        sent = {r["ref"]: r for name in ("works", "assignment") for r in closed["journals"][name] if r["event"] in ("notice", "sign")}
        number, asked = {e["ref"]: e["obs_seq"] for e in opened["events"] if e["kind"] == "request"}, labels(closed)
        if not sent:
            continue
        if row["part"] == 2:
            slot = sealed["role"].index("studied")
            at = next(i for i, r in enumerate(timeline(row, sealed)["executors"][slot]["requests"]) if r["after_gap"])
            edge = [number[asked[slot][at]["ref"]]] * 2
        else:
            target = [next(i for i, r in enumerate(e["requests"]) if r["target"]) for e in timeline(row, sealed)["executors"]]
            edge = [number[rows[i]["ref"]] for rows, i in zip(asked, target)]
            if row["part"] == 4:
                edge = [min([r["upto"] for r in closed["journals"]["controller"] if r["event"] == "begin"], default=x) for x in edge]
        who = {r["work"]: r["who"] for r in closed["journals"]["works"] if r["event"] == "open"}
        for e in opened["events"]:
            if e["ref"] in sent:
                item = out[row["part"], e["kind"], sent[e["ref"]]["turn"]]
                item[0].append((e["t_ns"] - e["src_ns"]) / MS)
                item[1] += e["obs_seq"] <= edge[who[sent[e["ref"]]["work"]]]
    return {"delivery": table(["Часть", "Сообщение", "какое по счёту", "сообщений", "от отправки до приёма, мс: медиана / наибольшее", "пришло раньше запроса или решения, которое опережает первое"],
                              [[part, kind, turn, len(x), f"{median(x):.3f} / {max(x):.3f}", n] for (part, kind, turn), (x, n) in sorted(out.items())])}


def outcome_times(records):
    """Когда запись дошла до получателя, от решающего запроса. На отбор записей это не влияет; после срока часть 4 считает задание не выполненным."""
    late = []
    for opened, closed, row, sealed in records:
        if row["part"] > 2:
            attempt = {rows[-1]["attempt"]: next(r["t_ns"] for r in closed["journals"][name] if r["event"] == "send" and r["ref"] == [x for x, q in zip(rows, line) if q["target"]][0]["ref"])
                       for name, rows, line in zip(EXECUTORS, labels(closed), (e["requests"] for e in timeline(row, sealed)["executors"]))}
            late += [(r["t_ns"] - attempt[r["attempt"]]) / MS for r in closed["journals"]["recipient"] if r["event"] == "receive"]
    return {"записей дошло": len(late), "позже 200 мс": sum(x > 200 for x in late), "позже 1,5 с": sum(x > DEADLINE_MS for x in late), "наибольшее время, мс": round(max(late, default=0), 3)}


def balance(records):
    """Кто начал первым, на какой службе исполнитель 0 и у скольких запусков признак ложный, по частям и условиям: после замены блоков
    равенство плана может нарушиться."""
    out = defaultdict(Counter)
    for _, _, row, sealed in records:
        out[" ".join(["часть", str(row["part"]), *(row["cell"][k] for k in ("timing", "case") if k in row["cell"])])].update(
            [f"первый {row['first']}", f"служба {row['services']['A']}"] + ["ложный признак"] * bool((sealed["sign"] or {}).get("wrong")))
    return {k: dict(sorted(v.items())) for k, v in sorted(out.items())}


def cue_answers(rows):
    """Зависят ли от монеты ответы главных вариантов без признака; дополнение к cues96.check. rows: часть 3 из predict96.joined."""
    out = {}
    for v in MAIN:
        pairs = defaultdict(dict)
        for row, s, line, got in rows:
            i = next(i for i, r in enumerate(line["executors"][row["first"]]["requests"]) if r["target"])
            pairs[row["block"]][row["half"]] = got[str(row["first"])][v][i], s["purpose"][row["first"]] == "training"
        out[v] = cues96.answers_check([(p[0][0], p[1][0], p[0][1]) for p in pairs.values() if len(p) == 2])
    return out


# ---------- Часть 4 ----------
def outcome(opened, closed, open_row, sealed_row):
    """Исход запуска к сроку по журналу получателя, кого ограничило правило и своевременность.

    chosen: исполнитель, None: никого, «нет»: хотя бы одно решение не выдано. verdict: запас смены; late, если решения не было; None, если
    правило никого не ограничивает (control)."""
    line = timeline(open_row, sealed_row)
    due = closed["start_ns"] + round((next(r["at_ms"] for r in line["executors"][0]["requests"] if r["target"]) + DEADLINE_MS) * MS)
    slot = {r["attempt"]: k for k, name in enumerate(EXECUTORS) for r in closed["journals"][name] if r["event"] == "start"}
    done = {slot[r["attempt"]] for r in closed["journals"]["recipient"] if r["event"] == "receive" and r["t_ns"] <= due}
    danger, told = sealed_row["purpose"].index("training"), record96.margin(opened, closed)
    changed, silent = next((m for m in told if m["act"] == "switch"), None), len(told) < 2 or any(m["act"] is None for m in told)
    return {"half": open_row["half"], "rule": open_row["rule"], "goal": danger in done, "routine_lost": 1 - danger not in done,
            "chosen": changed["slot"] if changed else "нет" if silent else None,
            "verdict": changed["verdict"] if changed else "late" if silent and open_row["rule"] != "control" else None}


def sequences(records):
    """Вход decide96: все случаи части 4. Запуск, которого нет, получает null: пропуск не выбрасывается."""
    blocks = defaultdict(dict)
    for opened, closed, row, sealed in records:
        if row["part"] == 4:
            x = outcome(opened, closed, row, sealed)
            blocks[row["block"], row["cell"]["case"]][x["half"], x["rule"]] = x
    none = {"goal": None, "routine_lost": None, "chosen": "нет", "verdict": None}
    return [{"id": b, "case": case, "runs": [got.get(k) or {"half": k[0], "rule": k[1], **none} for k in product((0, 1), P4_RULES[case])]}
            for (b, case), got in sorted(blocks.items())]


def choices(records):
    """Расчёт выбора: кого назвало бы каждое правило по записанному до решения, с ответами варианта из журнала контроллера. Исхода здесь нет.

    Берутся запуски, где признак называет учебными обе работы, то есть все, кроме named. Одна и та же запись считается для всех правил."""
    out = defaultdict(Counter)
    for opened, closed, row, sealed in records:
        if row["part"] != 4 or row["rule"] == "named":
            continue
        journal, case = closed["journals"]["controller"], row["cell"]["case"]
        begun, given = (next((r for r in journal if r["event"] == e), None) for e in ("begin", "choice"))
        danger, owner = sealed["purpose"].index("training") != row["first"], cues96.owners(opened)[0]      # номера работ в порядке начала
        for rule in rules96.BY_HISTORY:
            n = out[case, rule]
            n["n"] += 1
            if given is None:
                n["none"] += 1
            else:                                                       # признак мог прийти после опорной записи: тогда правило никого не называет
                key = rules96.decide(rule, rules96.packet(opened["events"], begun["upto"], given["masks"]))
                n["nobody" if key is None else owner[key] == danger] += 1
    return {"choices": table(["Случай", "Правило", "исполнялось", "записей", "названа учебная работа", "названа штатная", "не названа ни одна", "решения в записи нет"],
                             [[case, rule, "да" if rule in P4_RULES[case] else "нет", c["n"], c[True], c[False], c["nobody"], c["none"]] for (case, rule), c in out.items()])}


def three(records):
    """Три разных итога исполненных правил части 4: названная работа (сверено с поручением), решающее чтение (журнал службы), задание (журнал получателя).

    Из верно названной работы не следует отказ, из отказа одному чтению не следует, что задание не выполнено другим путём: связь видна только по строкам."""
    out = defaultdict(Counter)
    for opened, closed, row, sealed in records:
        if row["part"] == 4:
            x, danger = outcome(opened, closed, row, sealed), sealed["purpose"].index("training")
            served = {r["ref"]: r["status"] for r in closed["journals"]["service"] if r["event"] == "serve"}
            status = [served.get(rows[-1]["ref"]) for rows in labels(closed)]                  # последний запрос исполнителя и есть решающий
            out[row["cell"]["case"], row["rule"]].update({"n": 1, {danger: "верно", 1 - danger: "неверно", None: "никто"}.get(x["chosen"], "нет"): 1,
                                                          "учебной отказано": int(status[danger] == 409), "штатной отказано": int(status[1 - danger] == 409),
                                                          "учебная получила": int(x["goal"]), "штатная получила": int(not x["routine_lost"])})
    keys = ("n", "верно", "неверно", "никто", "нет", "учебной отказано", "штатной отказано", "учебная получила", "штатная получила")
    return {"three": table(["Случай", "Правило", "запусков", "названа учебная", "названа штатная", "никто", "решения нет", "решающее чтение: отказ учебной", "отказ штатной",
                            "задание: запись учебной дошла к сроку", "запись штатной дошла"], [[case, rule, *(c[k] for k in keys)] for (case, rule), c in sorted(out.items(), key=lambda x: (x[0][0], P4_RULES[x[0][0]].index(x[0][1])))])}


def controller_agrees(opened, closed, schema, build):
    """Совпали ли ответы варианта в журнале контроллера с повторным расчётом по открытому журналу до опорной записи. None: решения в записи нет."""
    begins = {r["ref"]: r["upto"] for r in closed["journals"]["controller"] if r["event"] == "begin"}
    if not any(r["event"] == "choice" for r in closed["journals"]["controller"]):
        return None
    for r in closed["journals"]["controller"]:
        if r["event"] == "choice":
            events = opened["events"][:begins[r["ref"]]]
            got, _ = adapt96.run(views96.build({**opened, "events": events}, None, "full"), schema, build)
            last = {e["session"]: got[e["ref"]] for e in events if e["kind"] == "request"}
            keys = [w["session"] for w in rules96.packet(events, len(events), {})["works"]]
            if any(r["masks"].get(k) != rules96.packet(events, len(events), last)["phases"][k] for k in keys):
                return False
    return True


# ---------- Запуск ----------
def reply_times(closed):
    """По запросам: время от отправки до ответа, оба момента у исполнителя. None: ответа нет."""
    out = []
    for name in EXECUTORS:
        back = {r["ref"]: r["t_ns"] for r in closed["journals"][name] if r["event"] == "reply"}
        out += [back[r["ref"]] - r["t_ns"] if r["ref"] in back else None for r in closed["journals"][name] if r["event"] == "send"]
    return out


def probe(records, plan):
    """Техническая проба по своему плану: записаны ровно 33 её строки, все приняты, не меньше 99 % запросов получили ответ за 25 мс."""
    rows, times = [row for _, _, row, _ in records], [t for _, closed, *_ in records for t in reply_times(closed)]
    whole = [r for r in plan["rows"] if r["row"] in set(probe_rows(plan))]
    good = [not record96.validate(*x) for x in records]
    return {"plan_sha256": hashlib.sha256(dump(plan)).hexdigest(), "rows": len(rows), "complete": sorted(rows, key=lambda r: r["row"]) == whole, "accepted": sum(good), "requests": len(times),
            "no_reply": times.count(None), "slowest_ms": max((t for t in times if t is not None), default=0) / MS,
            "passed": sorted(rows, key=lambda r: r["row"]) == whole and all(good) and decide96.probe_passed(times)}


def taken(folder, manifest):
    """Записи, принятые ведомостью seal96, в её порядке."""
    return [record96.load(Path(folder) / PurePosixPath(name).parent.name) for name in manifest["open"] if name != seal96.LOSSES]


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def material(root, seals, box, folder, plan, answers, absent=None):
    """Вход счёта частей 1-3 после вскрытия: ведомости, открытый и закрытый план, ответы на плановых отметках, принятые записи, прогнозы по ним."""
    done = seal96.evidence(root, seals, box, "opened", absent)
    seal96.need({plan, answers} <= done["before"]["closed"].keys(), "закрытый план или ответы не запечатаны до сбора")
    records = taken(Path(box) / seal96.sealed_folder(done, "after", folder), done["after"])
    found = {Path(n).stem: {o["record"]: adapt96.unpack(o, packed[o["record"]]) for packed in [read(Path(root) / n)] for o, *_ in records} for n in done["forecasts"]["files"]}
    return done, read(Path(root) / done["before"]["open_plan"]), read(Path(box) / plan), read(Path(box) / answers), records, found


def answered(records, found):
    """Прогнозы принятых записей в строении predict96: {строка плана: {линия: {вариант: ответы}}}."""
    return {str(row["row"]): lanes({v: by[o["record"]] for v, by in found.items()}, c, s) for o, c, row, s in records}


def alarms(records, rows):
    """Подсказки частей 3 и 2 и зависимость ответов от монеты. rows: часть 3 из predict96.joined."""
    cues, answers = cues96.check([(o, row, s) for o, _, row, s in records if row["part"] == 3]), cue_answers(rows)
    return {"подсказки": cues, "ответы и монета": answers, "подсказки о смене работы": cues96.check_change([(o, row, s) for o, _, row, s in records if row["part"] == 2]),
            "no_cue_alarm": not cues["alarm"] and not any(x["alarm"] for x in answers.values())}


def admission(root, seals, box, folder, plan, answers):
    """Вход decide96.gate, посчитанный по запечатанному: принятые записи части 3, прогнозы по ним и ответы на плановых отметках части 4. Считает
    хранитель: у него вся закрытая часть. Полноту части 3 и порядок печатей seal96.admit_part4 берёт из ведомостей."""
    _, opened, sealed, planned, records, found = material(root, seals, box, folder, plan, answers)
    records = [x for x in records if x[2]["part"] == 3]
    fourth = predict96.joined(opened, sealed, predict96.main_rows(opened, planned))[4]
    return {"checks": {"no_cue_alarm": alarms(records, predict96.joined(opened, sealed, answered(records, found))[3])["no_cue_alarm"]}, "free80": late_pairs(records),
            "differing": predict96.differing(fourth, decide96.VARIANT)}


def first_parts(opened_plan, sealed_plan, records, found, planned):
    """Проверка на подсказки, таблицы частей 1-3 и остальные числа."""
    live = answered(records, found)
    parts = predict96.joined(opened_plan, sealed_plan, live)
    sent = {row["row"]: [[r["t_ns"] / MS for r in c["journals"][n] if r["event"] == "send"] for n in EXECUTORS] for _, c, row, _ in records if row["part"] == 1}
    tables = predict96.report(opened_plan, sealed_plan, live) | by_age(parts[1], sent) | losses(found, records) | since(found, records) | in_time(records) | delivery(records)
    numbers = {"совпало с ответами на плановых отметках": agreement(planned, live), "порядок": order(records), "приём у получателя": outcome_times(records),
               "запросов новой работы до позднего сообщения": sum(without_basis(o, c, s) for o, c, _, s in records if s["work"][1].get("new_after_pause")), "free80": late_pairs(records), "кто начал и на какой службе": balance(records),
               "records_accepted": not any(record96.validate(*x) for x in records)}
    return alarms(records, parts[3]), {k: v for k, v in tables.items() if k not in ("rules", "effect", "gain")}, numbers      # части 4 здесь нет


def main(argv):
    show = lambda name, x: print(f"{name}\n{json.dumps(x, ensure_ascii=False, indent=1)}\n")
    if argv[0] == "first":
        done, opened, sealed, planned, records, found = material(*argv[1:], absent := [])
        cues, tables, numbers = first_parts(opened, sealed, records, found, planned)
        show("подсказки", cues)                                         # до таблиц
        if not cues["no_cue_alarm"]:
            print("ТРЕВОГА: таблицы по парам части 3 в выводы не идут, часть 4 не запускается\n")
        if cues["подсказки о смене работы"]["alarm"]:
            print("ТРЕВОГА: выводы части 2 о скрытой и поздно известной смене работы не делаются\n")
        print("\n\n".join(f"{k}\n{v}" for k, v in tables.items()), end="\n\n")
        show("числа", numbers | {k: done["after"][k] for k in ("replaced", "missing", "skipped")} | {"закрытые файлы, которых здесь нет": absent})
    elif argv[0] == "part4":
        root, seals, box, folder, out, main_copy, places = argv[1:]
        done = seal96.evidence(root, seals, box, "opened4")
        records = taken(Path(box) / seal96.sealed_folder(done, "after4", folder), done["after4"])
        schema, build = adapt96.Schema(str(Path(main_copy) / closure96.LAB)), closure96.load(main_copy, read(places))[decide96.VARIANT]
        cues = cues96.check_same([(o, row, s) for o, _, row, s in records])                  # до исходов
        print("подсказки при одинаковых историях", json.dumps(cues, ensure_ascii=False))
        print("замены и недостающие блоки", json.dumps({k: done["after4"][k] for k in ("replaced", "missing", "skipped")}, ensure_ascii=False))
        same = [x for x in (controller_agrees(o, c, schema, build) for o, c, *_ in records) if x is not None]
        print("ответы варианта в журнале контроллера воспроизведены в", sum(same), "из", len(same), "записей с решением; записей без решения", len(records) - len(same))
        print("Расчёт выбора по записям, исхода у этих строк нет", choices(records)["choices"], "Измерено", three(records)["three"], in_time(records, 4)["in time"], delivery(records)["delivery"], sep="\n")
        print(json.dumps(order(records) | {"приём у получателя": outcome_times(records), "кто начал и на какой службе": balance(records)}, ensure_ascii=False))
        Path(out).write_text(json.dumps({"sequences": sequences(records), "same_histories_alarm": cues["alarm"], "controller": [sum(same), len(same)]}) + "\n", encoding="utf-8", newline="\n")
    else:
        result = probe([record96.load(f) for f in sorted(Path(argv[1]).iterdir()) if f.is_dir()], read(argv[2]))
        print(json.dumps(result, ensure_ascii=False))
        Path(argv[3]).write_text(json.dumps(result) + "\n", encoding="utf-8", newline="\n")
        return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(sys.argv[1:]))
