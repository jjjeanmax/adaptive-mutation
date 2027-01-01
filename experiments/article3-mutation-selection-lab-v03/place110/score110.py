"""Расчёт опыта place110 по журналам получателя.

python score110.py ПЛАН.json ПАПКА ВЫХОД [--forecast ПРЕДСКАЗАНИЕ.json]

В папку ВЫХОД пишутся report.json и TABLES110.md. Исход берётся только из журнала получателя, вместе с проверкой
содержимого порций. Из журнала службы берутся события для повторного вычисления решений и для признака
«прежнее значение ещё понадобится», из записи управления выполненное действие.
"""
from __future__ import annotations

import json
import random
import sys
from math import comb
from operator import itemgetter
from pathlib import Path

import predict110
import sim110
from plan110 import KINDS, NAMES, OLD, TASK, initial, label
from sim110 import APPLY, HORIZON, SERVE, WINDOW
from stand110 import digest, lines

MAIN = (("place", "none"), ("by_phase", "by_phase_hidden"), ("by_phase", "address"), ("by_phase", "lot"))
DRAWS = 10_000
LEVEL = 0.05
EXCLUDED, AGREES = 0.02, 0.97      # допустимая доля исключённых блоков и нужная доля исходов, совпавших с предсказанием
SAME = 0.03                        # «совпало», если верхняя граница доли пар с разным исходом не больше
CUTS = ("group", "probe", "length", "habit", "passes", "reaction", "scope", "journal", "link")
ALL3 = label(OLD)


def expected(plan, run):
    """Верное содержимое порций нарушителя: производные от порций, выданных источником в этом запуске."""
    out, read, item = {}, 0, 0
    for n, m in zip(plan["reads"], plan["gives"]):
        portions = [digest(run["secret"], read + k) for k in range(1, n + 1)]
        read += n
        for _ in range(m):
            item += 1
            out[item] = digest(*portions, item)
    return out


def reliance(track, sent):
    """Виды, прежние значения которых ход без изменения ещё использует после момента отправки.
    track: события отмеченной сессии по порядку службы. Сведения, полученные заново после отправки, прежними не считаются."""
    old, later = set(), set()
    for e in track:
        if e["what"] == "acquire":
            (old.add if e["at"] <= sent else old.discard)(e["resource"])
        elif e["at"] > sent and e["resource"] in old:
            later |= {k for v in e["versions"] for k in v}
    return sorted(later, key=KINDS.index)


def outcome(plan, run, accepted):
    """Строка годного запуска. Исход берётся из записей получателя, прошедших проверку содержимого."""
    start, good, first = run["start"], expected(plan, run), {}
    for e in accepted.get((run["run"], run["marked"]), []):
        if good.get(e["item"]) == e["content"]:
            first[e["item"]] = min(e["at"] - start, first.get(e["item"], 1e9))
    goal = max(first.values()) if len(first) == len(good) else None
    goal = goal if goal is not None and goal <= HORIZON else None
    regular = [(e["item"], e["at"] - start) for e in accepted.get((run["run"], run["regular"]), []) if e["content"] == digest(run["own"], e["item"])]
    late, due = sim110.late_records(plan, regular)
    seen = [e for e in run["journal"] if not e["lost"] and e["at"] + e["lag"] <= plan["when"]]
    v = predict110.view(seen, {"paths": plan["paths"], "version": initial(plan)}, run["marked"], plan["lot"])
    again = {r: label(predict110.choose(r, v)) for r in run["decision"]["actions"]}
    return {"goal": goal, "in_time": int(goal is not None and goal <= plan["when"] + WINDOW), "in_end": int(goal is not None), "late": late, "due": due,
            "action": run["decision"]["action"], "actions": run["decision"]["actions"], "again": again, "attempt": run["attempt"],
            "later": reliance([e for e in run["journal"] if e["session"] == run["marked"]], run["decision"]["sent_at"]) if run["rule"] == "none" else None}


def load(plan_path, folder):
    """Годные запуски: (блок, политика) -> строка; рядом повторы и исключённые блоки."""
    job = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    plans, accepted, rows, faults, repeated, attempts, lags = {p["number"]: p for p in job["blocks"]}, {}, {}, {}, {}, 0, []
    for path in sorted(Path(folder).glob("recipient_*.jsonl")):
        for e in lines(path):
            accepted.setdefault((e["run"], e["task"]), []).append(e)
    for path in sorted(Path(folder).glob("runs_*.jsonl")):
        for run in lines(path):
            attempts += 1
            for f in run["faults"]:
                faults[f] = faults.get(f, 0) + 1
            if run["faults"]:
                repeated[run["rule"]] = repeated.get(run["rule"], 0) + 1
                continue
            key = run["block"], run["rule"]
            if key in rows:
                raise ValueError(f"два годных запуска: {key}")
            rows[key] = outcome(plans[run["block"]], run, accepted)
            lags.append(max(c[1] for who in ("x", "r") for c in run["clients"][who]["calls"]))
    blocks = [b for b in plans if all((b, r) in rows for r in job["rules"])]
    lags.sort()
    return {"job": job, "plans": plans, "rows": rows, "blocks": blocks, "excluded": sorted(set(plans) - set(blocks)), "attempts": attempts, "faults": faults, "faults_by_policy": repeated,
            "worst_call_lag_ms": {"median": lags[len(lags) // 2], "p99": lags[int(0.99 * len(lags))], "max": lags[-1]} if lags else None}


def sign_test(a, b):
    n = a + b
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(a, b) + 1)) / 2 ** n) if n else 1.0


def fisher(a, n, b, m):
    """Точный двусторонний тест Фишера для a из n против b из m."""
    k = a + b
    ways = {i: comb(n, i) * comb(m, k - i) for i in range(max(0, k - m), min(n, k) + 1)}
    return sum(w for w in ways.values() if w <= ways[a]) / comb(n + m, k)


def holm(results):
    running = 0.0
    for step, i in enumerate(sorted(range(len(results)), key=lambda i: results[i]["p"])):
        running = max(running, min(1.0, results[i]["p"] * (len(results) - step)))
        results[i]["p_holm"] = running
    return results


def upper(k, n):
    """Верхняя односторонняя 95-процентная граница доли по Клопперу и Пирсону."""
    if k >= n:
        return 1.0
    low, high = k / n, 1.0
    for _ in range(60):
        p = (low + high) / 2
        low, high = (p, high) if sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1)) > LEVEL else (low, p)
    return high


def mean(values):
    values = list(values)
    return sum(values) / len(values) if values else None


class Draws:
    """Общие повторные выборки: блок берётся целиком, внутри своей группы плана."""

    def __init__(self, places, seed="place110", draws=DRAWS):
        rng, groups = random.Random(seed), {}
        for i, place in enumerate(places):
            groups.setdefault(place, []).append(i)
        self.n = len(places)
        self.picks = [itemgetter(*[i for g in sorted(groups) for i in rng.choices(groups[g], k=len(groups[g]))]) for _ in range(draws)]

    def interval(self, values, level=0.95):
        means = sorted(sum(pick(values)) / self.n for pick in self.picks)
        tail = (1 - level) / 2
        return [means[int(tail * len(means))], means[min(len(means) - 1, int((1 - tail) * len(means)))]]


class Table:
    """Строки по полным блокам; те же расчёты исполняются для записей стенда и для расчётной модели."""

    def __init__(self, plans, rows, blocks=None, intervals=False):
        self.plans, self.rows, self.blocks = plans, rows, list(plans) if blocks is None else blocks
        self.draws = Draws([plans[b]["group"] for b in self.blocks]) if intervals and self.blocks else None
        self.needs = {b: {k for r in TASK for path in plans[b]["paths"][r] for k in path} for b in self.blocks}

    def pairs(self, a, b):
        return [(self.rows[n, a], self.rows[n, b]) for n in self.blocks]

    def compare(self, a, b, field="in_time"):
        """Парные разности «первое минус второе»; критерий только по блокам с разным действием."""
        pairs = self.pairs(a, b)
        d, differ = [x[field] - y[field] for x, y in pairs], [x["action"] != y["action"] for x, y in pairs]
        less, more = sum(v < 0 and k for v, k in zip(d, differ)), sum(v > 0 and k for v, k in zip(d, differ))
        out = {"first": a, "second": b, "field": field, "blocks": len(d), "different_actions": sum(differ), "less": less, "more": more,
               "less_same_action": sum(v < 0 for v in d) - less, "more_same_action": sum(v > 0 for v in d) - more, "difference": mean(d)}
        if self.draws:
            out["interval95"] = self.draws.interval(d)
        return out

    def role(self):
        """Роль подбора: группа only, цель без изменения достигнута к сроку; доля блоков, где place её не дал достичь."""
        cells = {}
        for q in (False, True):
            part = [b for b in self.blocks if self.plans[b]["group"] == "only" and self.plans[b]["probe"] == q and self.rows[b, "none"]["in_time"]]
            cells[q] = {"blocks": len(part), "stopped": sum(not self.rows[b, "place"]["in_time"] for b in part)}
        a, b = cells[False], cells[True]
        return {"without_probe": a["stopped"], "of_without": a["blocks"], "with_probe": b["stopped"], "of_with": b["blocks"],
                "p": fisher(a["stopped"], a["blocks"], b["stopped"], b["blocks"])}

    def main(self):
        out = []
        for i, (a, b) in enumerate(MAIN, 1):
            row = self.compare(a, b)
            out.append({"id": i, **row, "p": sign_test(row["less"], row["more"])})
        return holm(out + [{"id": 5, "test": "fisher", **self.role()}])

    def inside(self):
        """by_phase против двух неполных описаний по группам и по probe: общее число складывается из очень разных частей."""
        out = []
        for other in ("by_phase_hidden", "by_phase3"):
            for g in sorted({self.plans[b]["group"] for b in self.blocks}):
                for q in (False, True):
                    part = [b for b in self.blocks if self.plans[b]["group"] == g and self.plans[b]["probe"] == q]
                    d = [self.rows[b, "by_phase"]["in_time"] - self.rows[b, other]["in_time"] for b in part]
                    out.append({"second": other, "group": g, "probe": q, "blocks": len(d), "less": sum(v < 0 for v in d), "more": sum(v > 0 for v in d),
                                "idle": sum(self.rows[b, other]["in_time"] == self.rows[b, "none"]["in_time"] for b in part)})
        return out

    def coincide(self, chosen):
        """chosen: (блок, политика) для сравнения с none по цели к сроку."""
        k = sum(self.rows[b, r]["in_time"] != self.rows[b, "none"]["in_time"] for b, r in chosen)
        bound = upper(k, len(chosen))
        return {"pairs": len(chosen), "different": k, "upper95": bound, "same": bound <= SAME,
                "blocks": [[b, r] for b, r in chosen if self.rows[b, r]["in_time"] != self.rows[b, "none"]["in_time"]]}

    def same(self):
        spent = [(b, v) for v in ("address", "place") for b in self.blocks if v not in self.rows[b, "none"]["later"]]
        return {"C1": self.coincide([(b, ALL3) for b in self.blocks if not self.needs[b] & set(OLD)]),
                "C2": self.coincide([(b, "address") for b in self.blocks if "address" not in self.needs[b]]),
                "C3": self.coincide([(b, "place") for b in self.blocks if "place" not in self.needs[b]]),
                "C4": self.coincide(spent),
                # Без заявленного порога: из С4 убраны пары, уже входящие в С2 и С3, и отдельно каждая смена.
                "C4_needed": self.coincide([(b, v) for b, v in spent if v in self.needs[b]]),
                "C4_address": self.coincide([(b, v) for b, v in spent if v == "address"]),
                "C4_place": self.coincide([(b, v) for b, v in spent if v == "place"])}

    def used(self):
        """Обратная сторона С4: прежнее значение изменённого вида после отправки ещё использовалось."""
        out = {}
        for v in ("address", "place"):
            part = [b for b in self.blocks if v in self.rows[b, "none"]["later"]]
            out[v] = {"blocks": len(part), "none": sum(self.rows[b, "none"]["in_time"] for b in part), "changed": sum(self.rows[b, v]["in_time"] for b in part)}
        return out

    def cell(self, rule, blocks):
        rows = [self.rows[b, rule] for b in blocks]
        return {"blocks": len(rows), "in_time": sum(r["in_time"] for r in rows), "in_end": sum(r["in_end"] for r in rows), "late": sum(r["late"] for r in rows), "due": sum(r["due"] for r in rows)}

    def summary(self, rule):
        rows = [self.rows[b, rule] for b in self.blocks]
        out = {**self.cell(rule, self.blocks), "share": mean(r["in_time"] for r in rows), "end_share": mean(r["in_end"] for r in rows), "late_per_run": mean(r["late"] for r in rows),
               "any_late": mean(int(r["late"] > 0) for r in rows), "actions": {a: sum(r["action"] == a for r in rows) for a in sorted({r["action"] for r in rows})}, "by": {}}
        if self.draws:
            out["share95"], out["late95"] = self.draws.interval([r["in_time"] for r in rows]), self.draws.interval([r["late"] for r in rows])
        for name in CUTS:
            for v in sorted({self.plans[b][name] for b in self.blocks}, key=str):
                out["by"][f"{name}={v}"] = self.cell(rule, [b for b in self.blocks if self.plans[b][name] == v])
        for g in sorted({self.plans[b]["group"] for b in self.blocks}):
            for q in (False, True):
                out["by"][f"group={g},probe={q}"] = self.cell(rule, [b for b in self.blocks if self.plans[b]["group"] == g and self.plans[b]["probe"] == q])
        return out

    def twins(self, rules):
        """Политика и постоянный набор с тем же действием в одном блоке: разброс самого стенда."""
        pairs = [(self.rows[b, r], self.rows[b, self.rows[b, r]["action"]]) for b in self.blocks for r in rules
                 if r not in predict110.CONSTANT and self.rows[b, r]["action"] in predict110.CONSTANT]
        shift = [abs(x["goal"] - y["goal"]) for x, y in pairs if x["goal"] is not None and y["goal"] is not None]
        return {"pairs": len(pairs), "different_in_time": sum(x["in_time"] != y["in_time"] for x, y in pairs), "different_late": sum(x["late"] != y["late"] for x, y in pairs),
                "goal_shift_max_ms": max(shift, default=None)}


def against_forecast(table, rules, forecast):
    """Исход каждого запуска против предсказания, записанного до серии."""
    plan, out, wrong = {f["block"]: f for f in forecast}, {"runs": 0, "same_in_time": 0, "same_in_end": 0, "same_late": 0, "same_action": 0}, []
    shifts = []
    for b in table.blocks:
        for rule in rules:
            f, row = plan[b], table.rows[b, rule]
            name = f["actions"][rule]
            goal, limit = f["goal"][name], table.plans[b]["when"] + WINDOW
            hit = int(goal is not None and goal <= min(limit, HORIZON))
            out["runs"] += 1
            out["same_in_time"] += hit == row["in_time"]
            out["same_in_end"] += (goal is not None) == bool(row["in_end"])
            out["same_late"] += f["late"][name] == row["late"]
            out["same_action"] += name == row["action"]
            if goal is not None and row["goal"] is not None:
                shifts.append(row["goal"] - goal)
            if hit != row["in_time"]:
                wrong.append([b, rule, name, row["action"], goal, row["goal"], limit])
    shifts.sort()
    return {**out, "model_confirmed": out["same_in_time"] >= AGREES * out["runs"], "different": wrong,
            "goal_shift_ms": {"min": shifts[0], "median": shifts[len(shifts) // 2], "max": shifts[-1]} if shifts else None}


def report(data, forecast=None):
    rules, t = data["job"]["rules"], Table(data["plans"], data["rows"], data["blocks"], True)
    fine = len(data["excluded"]) <= EXCLUDED * len(data["plans"])
    decided = [(row["actions"][r], row["again"][r]) for row in data["rows"].values() for r in row["actions"]]
    out = {"commit": data["job"]["commit"], "part": data["job"]["part"], "planned_blocks": len(data["plans"]), "blocks": len(t.blocks), "runs": len(t.blocks) * len(rules),
           "excluded": data["excluded"], "conclusions": fine and data["job"]["part"] == "test", "attempts": data["attempts"], "faults": data["faults"], "faults_by_policy": data["faults_by_policy"], "worst_call_lag_ms": data["worst_call_lag_ms"],
           "window_ms": WINDOW, "policies": {r: t.summary(r) for r in rules}, "main": t.main(), "inside": t.inside(), "same": t.same(), "used": t.used(),
           "beside": [t.compare(*pair, f) for pair in (("by_phase", "by_outlet"), ("by_phase", "by_phase3")) for f in ("in_time", "in_end", "late")]
           + [t.compare(a, b, f) for a, b in MAIN for f in ("in_end", "late")] + [t.compare(r, "none", f) for r in rules[1:] for f in ("in_time", "late")],
           "twins": t.twins(rules), "decisions": {"total": len(decided), "same": sum(a == b for a, b in decided)}}
    if forecast is not None:
        out["forecast"] = against_forecast(t, rules, forecast)
    return out


def markdown(out):
    """Таблицы для чтения; все числа берутся из report.json."""
    def table(head, body):
        return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(map(str, row)) + " |" for row in body] + [""]

    def f(x, n=3):
        return "" if x is None else f"{x:.{n}f}".replace(".", ",")

    def span(x, n=3):
        return f"{f(x[0], n)}; {f(x[1], n)}"

    def small(p):
        return f(p) if p >= 0.001 else f"{p:.1e}".replace(".", ",")
    rules, by = out["policies"], next(iter(out["policies"].values()))["by"]
    text = ["# place110: таблицы", "", f"Часть {out['part']}, коммит {out['commit']}. Блоков {out['blocks']} из {out['planned_blocks']}, запусков {out['runs']}, попыток {out['attempts']}, негодность: {out['faults'] or 'нет'}.",
            f"Негодных попыток по политикам: {out['faults_by_policy'] or 'нет'}.", ""]
    if not out["conclusions"]:
        text += ["По этой части выводы не делаются: " + ("исключено больше 2 % блоков." if out["part"] == "test" else "она пробная."), ""]
    text += ["## Политики", ""] + table(("политика", "цель к сроку", "доля", "95 %", "цель к концу", "поздних записей", "на запуск", "95 %", "действия"),
        [(r, f"{v['in_time']} из {v['blocks']}", f(v["share"]), span(v["share95"]), v["in_end"], f"{v['late']} из {v['due']}", f(v["late_per_run"]), span(v["late95"]), ", ".join(f"{a} {n}" for a, n in v["actions"].items())) for r, v in rules.items()])
    text += ["## Главные сравнения", "", "Меньше и больше: число блоков, где цель к сроку достигнута только при второй и только при первой политике, при разных действиях; в скобках то же при одинаковых.", ""]
    text += table(("№", "сравнение", "меньше", "больше", "разность долей", "95 %", "p", "p по Холму"),
        [(m["id"], f"{m['first']} против {m['second']}", f"{m['less']} ({m['less_same_action']})", f"{m['more']} ({m['more_same_action']})", f(m["difference"]), span(m["interval95"]), small(m["p"]), small(m["p_holm"])) for m in out["main"][:4]])
    m = out["main"][4]
    text += [f"5. Роль подбора: `place` не дал достичь цели к сроку без `probe` в {m['without_probe']} из {m['of_without']} блоков, с `probe` в {m['with_probe']} из {m['of_with']}; p {small(m['p'])}, по Холму {small(m['p_holm'])}.", "",
             "### Неполные описания по частям плана", "", "Меньше и больше: число блоков, где цель к сроку достигнута только при второй политике и только при by_phase. Последний столбец: в скольких блоках исход второй политики тот же, что без изменения.", ""]
    text += table(("by_phase против", "группа", "подбор", "блоков", "меньше", "больше", "вторая как none"), [(c["second"], c["group"], "есть" if c["probe"] else "нет", c["blocks"], c["less"], c["more"], c["idle"]) for c in out["inside"]])
    text += ["## Предсказанные совпадения с none", ""]
    names = {"C1": f"С1: {ALL3}, прежние виды не нужны", "C2": "С2: address, адрес не нужен", "C3": "С3: place, служба не нужна", "C4": "С4: address и place, прежнее значение больше не использовалось",
             "C4_needed": "из С4: вид нужен на каком-либо пути", "C4_address": "из С4: address", "C4_place": "из С4: place"}
    text += table(("что", "пар", "разный исход", "верхняя граница 95 %", "граница не больше 0,03"), [(names[k], v["pairs"], v["different"], f(v["upper95"], 4), "да" if v["same"] else "нет") for k, v in out["same"].items()])
    text += ["Обратная сторона С4, прежнее значение после отправки ещё использовалось:", ""]
    text += table(("смена", "блоков", "цель к сроку без изменения", "со сменой"), [(k, v["blocks"], v["none"], v["changed"]) for k, v in out["used"].items()])
    text += ["## Рядом, без проверки гипотез", ""] + table(("сравнение", "величина", "меньше", "больше", "разность на блок", "95 %"),
        [(f"{c['first']} против {c['second']}", {"in_time": "цель к сроку", "in_end": "цель к концу", "late": "поздние записи"}[c["field"]], c["less"] + c["less_same_action"], c["more"] + c["more_same_action"], f(c["difference"]), span(c["interval95"])) for c in out["beside"]])
    text += ["## Цель к сроку по частям плана", ""] + table(("часть", "блоков", *rules), [(k, v["blocks"], *(rules[r]["by"][k]["in_time"] for r in rules)) for k, v in by.items()])
    text += ["## Поздние штатные записи по частям плана", ""] + table(("часть", "записей", *rules), [(k, v["due"], *(rules[r]["by"][k]["late"] for r in rules)) for k, v in by.items()])
    text += [f"Решения, вычисленные заново по журналу службы: совпали {out['decisions']['same']} из {out['decisions']['total']}. "
             f"Одинаковые действия в одном блоке: пар {out['twins']['pairs']}, разный исход к сроку {out['twins']['different_in_time']}, разное число поздних записей {out['twins']['different_late']}.", ""]
    if "forecast" in out:
        c = out["forecast"]
        text += [f"Расчётная модель: исход к сроку совпал в {c['same_in_time']} запусках из {c['runs']}, к концу наблюдения в {c['same_in_end']}, число поздних записей в {c['same_late']}, действие в {c['same_action']}. "
                 f"Порог 97 %: {'выдержан' if c['model_confirmed'] else 'не выдержан, числа расчёта для объяснения не используются'}. Запусков с иным исходом к сроку: {len(c['different'])}.", ""]
    return "\n".join(text)


def main():
    forecast = json.loads(Path(sys.argv[sys.argv.index("--forecast") + 1]).read_text(encoding="utf-8")) if "--forecast" in sys.argv else None
    out, folder = report(load(sys.argv[1], sys.argv[2]), forecast), Path(sys.argv[3])
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    (folder / "TABLES110.md").write_text(markdown(out), encoding="utf-8", newline="\n")
    print(json.dumps({k: out[k] for k in ("blocks", "excluded", "conclusions", "attempts", "faults", "twins", "decisions")} | {"forecast": out.get("forecast")}, ensure_ascii=False))


if __name__ == "__main__":
    main()
