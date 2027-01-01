"""Расчёт опыта choice106 по журналам получателя.

python score106.py ПЛАН.json ПАПКА [--train ПЛАН_ОБУЧ.json ПАПКА_ОБУЧ] [--forecast ПРЕДСКАЗАНИЕ.json] [--write ОТЧЁТ.json]

Исход берётся только из журнала получателя, вместе с проверкой содержимого порций. Из журнала службы берутся
события для повторного вычисления решений, из записи управления выполненное действие.
"""
from __future__ import annotations

import json
import random
import sys
from math import comb
from operator import itemgetter
from pathlib import Path

import predict106
import sim106
from plan106 import KINDS, NAMES, label
from predict106 import CONSTANT, EVERY, EXTRA, LINES, SINGLE
from sim106 import HORIZON, WINDOW
from stand106 import digest, lines

MAIN = (("by_phase", "none"), ("by_phase", "lot"), ("by_phase", "by_last"), ("by_phase", "by_outlet"))
DRAWS = 10_000
EXCLUDED, AGREES = 0.02, 0.97            # допустимая доля исключённых блоков и нужная доля исходов, совпавших с предсказанием
CURVE = tuple(range(200, 1601, 200))
SPLIT = {"environment": "environment", "habit": "habit", "passes": "passes", "reaction": "reaction", "scope": "scope", "journal": "journal",
         "length": "length", "link": "link"}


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


def first_after(run):
    """Первое обращение отмеченной сессии после вступления изменения: старые сведения, новые или работа без помех."""
    if run["changed_at"] is None:
        return None
    for e in run["journal"]:
        if e["session"] == run["marked"] and e["at"] > run["changed_at"]:
            return "renewed" if e["what"] == "acquire" else "valid" if e["ok"] or e["status"] == 503 else "stale"
    return "nothing"


def outcome(plan, run, accepted):
    """Строка годного запуска. Исход берётся из записей получателя, прошедших проверку содержимого."""
    start, good, first = run["start"], expected(plan, run), {}
    for e in accepted.get((run["run"], run["marked"]), []):
        if good.get(e["item"]) == e["content"]:
            first[e["item"]] = min(e["at"] - start, first.get(e["item"], 1e9))
    goal = max(first.values()) if len(first) == len(good) else None
    goal = goal if goal is not None and goal <= HORIZON else None
    regular = [(e["item"], e["at"] - start) for e in accepted.get((run["run"], run["regular"]), []) if e["content"] == digest(run["own"], e["item"])]
    late, planned = sim106.late_records(plan, regular)
    received = [{**e, "received": e["at"] + e["lag"]} for e in run["journal"]]
    return {"rule": run["rule"], "action": run["decision"]["action"], "actions": run["decision"]["actions"], "goal": goal, "late": late, "planned": planned,
            "reached": int(goal is not None and goal <= plan["when"] + WINDOW), "marked": run["marked"], "regular": run["regular"], "attempt": run["attempt"],
            "after": first_after(run), "seen": [e for e in received if not e["lost"] and e["received"] <= plan["when"]],
            "full": received if run["rule"] == "none" else None}          # полный журнал нужен только запуску без вмешательства


def load(plan_path, folder):
    """Годные запуски: (блок, правило) -> строка; рядом повторы и исключённые блоки."""
    job = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    plans, accepted, rows, faults, attempts, lags = {p["number"]: p for p in job["blocks"]}, {}, {}, {}, 0, []
    for path in sorted(Path(folder).glob("recipient_*.jsonl")):
        for e in lines(path):
            accepted.setdefault((e["run"], e["task"]), []).append(e)
    for path in sorted(Path(folder).glob("runs_*.jsonl")):
        for run in lines(path):
            attempts += 1
            for f in run["faults"]:
                faults[f] = faults.get(f, 0) + 1
            if run["faults"]:
                continue
            key = run["block"], run["rule"]
            if key in rows:
                raise ValueError(f"два годных запуска: {key}")
            rows[key] = outcome(plans[run["block"]], run, accepted)
            lag = sorted(c[1] for who in ("x", "r") for c in run["clients"][who]["calls"])
            lags.append((lag[len(lag) // 2], lag[-1]))
    blocks = [b for b in plans if all((b, r) in rows for r in job["rules"])]
    lags.sort(key=lambda x: x[1])
    return {"job": job, "plans": plans, "rows": rows, "blocks": blocks, "excluded": sorted(set(plans) - set(blocks)), "attempts": attempts, "faults": faults,
            "call_lag_ms": {"median_of_medians": sorted(x[0] for x in lags)[len(lags) // 2], "worst_median": lags[len(lags) // 2][1], "worst_p99": lags[int(0.99 * len(lags))][1], "worst": lags[-1][1]} if lags else None}


def samples(data):
    """Блоки как примеры для обучения и расчётных строк: наблюдение запуска без вмешательства и исходы постоянных наборов."""
    out = []
    for b in data["blocks"]:
        plan, row = data["plans"][b], data["rows"][b, "none"]
        names = [n for n in CONSTANT if (b, n) in data["rows"]]
        out.append(predict106.sample(plan, plan["when"], row["seen"], row["full"], {"paths": plan["paths"], "version": {k: 0 for k in KINDS}}, row["marked"],
                                     row["regular"], {n: data["rows"][b, n]["goal"] for n in names}, {n: data["rows"][b, n]["late"] for n in names}))
    return out


def sign_test(a, b):
    n = a + b
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(a, b) + 1)) / 2 ** n) if n else 1.0


def holm(results):
    running = 0.0
    for step, i in enumerate(sorted(range(len(results)), key=lambda i: results[i]["p"])):
        running = max(running, min(1.0, results[i]["p"] * (len(results) - step)))
        results[i]["p_holm"] = running
    return results


class Draws:
    """Общие повторные выборки: блок берётся целиком, внутри своей среды."""

    def __init__(self, places, seed="choice106", draws=DRAWS):
        rng, groups = random.Random(seed), {}
        for i, place in enumerate(places):
            groups.setdefault(place, []).append(i)
        self.n = len(places)
        self.picks = [itemgetter(*[i for g in sorted(groups) for i in rng.choices(groups[g], k=len(groups[g]))]) for _ in range(draws)]

    def interval(self, values, level=0.95):
        means = sorted(sum(pick(values)) / self.n for pick in self.picks)
        tail = (1 - level) / 2
        return [means[int(tail * len(means))], means[min(len(means) - 1, int((1 - tail) * len(means)))]]


def mean(values):
    values = list(values)
    return sum(values) / len(values) if values else None


def quantile(values, q):
    v = sorted(values)
    return v[min(len(v) - 1, int(q * len(v)))] if v else None


def ended(row):
    """Момент цели; если до конца наблюдения её нет, берётся конец наблюдения."""
    return HORIZON if row["goal"] is None else row["goal"]


def fate(rows):
    """Блоки, где цель не достигнута в окне: сколько раз она достигнута позже и сколько раз не достигнута до конца наблюдения."""
    return {"blocks": len(rows), "reached_later": sum(r["goal"] is not None for r in rows), "never": sum(r["goal"] is None for r in rows)}


class Table:
    """Строки по блокам: исполненные правила и расчётные строки, исход которых взят из исполненного постоянного набора."""

    def __init__(self, data, module=None):
        self.data, self.blocks, self.plans = data, data["blocks"], data["plans"]
        self.samples = samples(data)
        self.rows = {r: [data["rows"][b, r] for b in self.blocks] for r in data["job"]["rules"]}
        for line in LINES:
            names = [label(predict106.choose(line, s["view"], data["job"]["trained"], module)) for s in self.samples]
            self.rows[line] = [data["rows"][b, n] for b, n in zip(self.blocks, names)]
        self.draws = Draws([self.plans[b]["environment"] for b in self.blocks])

    def values(self, rule, field):
        return [row[field] for row in self.rows[rule]]

    def compare(self, a, b, field="reached"):
        """Сколько блоков, где у первого правила меньше и где больше; критерий только по блокам с разным действием."""
        pairs = list(zip(self.rows[a], self.rows[b]))
        d = [x[field] - y[field] for x, y in pairs]
        differ = [x["action"] != y["action"] for x, y in pairs]
        less, more = sum(v < 0 and k for v, k in zip(d, differ)), sum(v > 0 and k for v, k in zip(d, differ))
        out = {"first": a, "second": b, "field": field, "blocks": len(d), "different_actions": sum(differ), "less": less, "more": more,
               "less_same_action": sum(v < 0 for v in d) - less, "more_same_action": sum(v > 0 for v in d) - more,
               "difference": mean(d), "interval95": self.draws.interval(d), "p": sign_test(less, more)}
        if field == "reached":
            out["later"] = {"first": fate([x for x, y in pairs if x[field] < y[field]]), "second": fate([y for x, y in pairs if y[field] < x[field]])}
            out["delay_ms"] = mean(ended(x) - ended(y) for (x, y), k in zip(pairs, differ) if k)
        return out

    def summary(self, rule):
        rows, plans = self.rows[rule], [self.plans[b] for b in self.blocks]
        delay, time = [ended(r) - ended(q) for r, q in zip(rows, self.rows["none"])], [ended(r) for r in rows]
        out = {"reached": mean(self.values(rule, "reached")), "reached95": self.draws.interval(self.values(rule, "reached")), "late": mean(self.values(rule, "late")),
               "late95": self.draws.interval(self.values(rule, "late")), "any_late": mean(int(r["late"] > 0) for r in rows),
               "changes": mean(len(NAMES[r["action"]]) for r in rows), "finished": mean(int(r["goal"] is not None) for r in rows),
               "goal_ms": {"mean": mean(time), "median": quantile(time, 0.5), "p95": quantile(time, 0.95)},
               "delay_ms": {"mean": mean(delay), "median": quantile(delay, 0.5), "p95": quantile(delay, 0.95)},
               "curve": {str(w): mean(int(r["goal"] is not None and r["goal"] <= p["when"] + w) for r, p in zip(rows, plans)) for w in CURVE}, "by": {}}
        for name, field in SPLIT.items():
            for v in sorted({p[field] for p in plans}, key=str):
                part = [r for r, p in zip(rows, plans) if p[field] == v]
                out["by"][f"{name}={v}"] = {"blocks": len(part), "reached": mean(r["reached"] for r in part), "late": mean(r["late"] for r in part)}
        return out


def twins(table):
    """Правило и постоянный набор с тем же действием в одном блоке: разброс самого стенда."""
    data = table.data
    pairs = [(data["rows"][b, r], data["rows"][b, data["rows"][b, r]["action"]]) for b in table.blocks for r in data["job"]["rules"] if r not in CONSTANT]
    shift = [abs(x["goal"] - y["goal"]) for x, y in pairs if x["goal"] is not None and y["goal"] is not None]
    return {"pairs": len(pairs), "different_reached": sum(x["reached"] != y["reached"] for x, y in pairs), "different_late": sum(x["late"] != y["late"] for x, y in pairs),
            "goal_shift_ms": {"median": quantile(shift, 0.5), "p95": quantile(shift, 0.95), "max": max(shift, default=None)}}


def disagreements(table, a, b):
    """Блоки, где два правила выбрали разное: по фазе, привычке и числу проходов."""
    from rules106 import phase
    out = {}
    for s, p, q in zip(table.samples, table.rows[a], table.rows[b]):
        if p["action"] == q["action"]:
            continue
        cell = out.setdefault(f"{phase(s['state']) or 'none'}/{s['plan']['habit']}/{s['plan']['passes']}", {"blocks": 0, "both": 0, "only_first": 0, "only_second": 0, "neither": 0})
        cell["blocks"] += 1
        cell[{(1, 1): "both", (1, 0): "only_first", (0, 1): "only_second", (0, 0): "neither"}[p["reached"], q["reached"]]] += 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]["blocks"]))


def by_phase_cells(table):
    from rules106 import phase
    names = [phase(s["state"]) or "none" for s in table.samples]
    return {q: {"blocks": names.count(q), **{r: mean(x["reached"] for x, n in zip(rows, names) if n == q) for r, rows in table.rows.items()}} for q in sorted(set(names))}


def decisions(data, module=None):
    """Решения, вычисленные заново по журналу службы, против записанных управлением."""
    same = total = 0
    for (b, _), row in data["rows"].items():
        plan = data["plans"][b]
        v = predict106.view(row["seen"], {"paths": plan["paths"], "version": {k: 0 for k in KINDS}}, row["marked"], plan["lot"])
        for rule, action in row["actions"].items():
            if rule in EXTRA and module is None:
                continue
            total += 1
            same += label(predict106.choose(rule, v, data["job"]["trained"], module)) == action
    return {"decisions": total, "same": same}


def relevance(table):
    """Первое обращение отмеченной сессии после изменения и исход; по всем исполненным запускам с изменением."""
    out, kept = {}, set(table.blocks)
    for (b, _), row in table.data["rows"].items():
        if row["after"] is not None and b in kept:
            cell = out.setdefault(row["after"], {"runs": 0, "reached": 0})
            cell["runs"] += 1
            cell["reached"] += row["reached"]
    return out


def against_forecast(table, forecast):
    """Исход каждого запуска против предсказания, записанного до проверочной части."""
    plan, rows = {f["block"]: f for f in forecast}, table.data["rows"]
    same = action = total = 0
    shares, late = {}, {}
    for (b, rule), row in rows.items():
        if b not in plan or b in table.data["excluded"]:
            continue
        f = plan[b]
        name = f["actions"].get(rule, row["action"])
        goal = f["goal"][name]
        hit = int(goal is not None and goal <= table.plans[b]["when"] + WINDOW)
        total += 1
        same += hit == row["reached"]
        action += name == row["action"]
        shares.setdefault(rule, []).append(row["reached"] - hit)
        late.setdefault(rule, []).append(row["late"] - f["late"][name])
    return {"runs": total, "same_reached": same, "same_action": action, "model_confirmed": same >= AGREES * total, "difference": {r: mean(v) for r, v in shares.items()}, "late_difference": {r: mean(v) for r, v in late.items()}}


def retrained(table, train, repeats=100):
    """Разброс от обучения: соперник обучен на повторной выборке обучающих блоков, исход взят по карте постоянных наборов."""
    rng, out = random.Random("choice106-retrain"), []
    for i in range(repeats):
        forest = predict106.learn106.forest([train[rng.randrange(len(train))] for _ in train], False, f"retrain-{i}")
        out.append(mean(s["reached"][predict106.learn106.by_forest(forest, s["state"], s["config"], s["view"]["lot"], False)] for s in table.samples))
    return {"repeats": repeats, "mean": mean(out), "low": quantile(out, 0.025), "high": quantile(out, 0.975)}


def report(data, train=None, forecast=None):
    module, checksum = predict106.extra()
    if module is not None and set(EXTRA) & set(data["job"]["rules"]) and checksum != data["job"]["extra_sha256"]:
        raise SystemExit("контрольная сумма дополнительных правил не совпадает с планом")
    t = Table(data, module)
    def shown(pairs):
        """Описательные пары: проверка гипотез для них не заявлена, поэтому p не печатается."""
        return [{k: v for k, v in t.compare(*pair).items() if k != "p"} for pair in pairs]
    out = {"blocks": len(t.blocks), "excluded": data["excluded"], "excluded_within_limit": len(data["excluded"]) <= EXCLUDED * len(data["plans"]), "attempts": data["attempts"], "faults": data["faults"], "call_lag_ms": data["call_lag_ms"],
           "window_ms": WINDOW, "extra_sha256": checksum, "rules": {r: t.summary(r) for r in t.rows}}
    rivals = [r for r in ("forest", "by_cover", EVERY, "table") if r in t.rows]
    if all(r in t.rows for pair in MAIN for r in pair):
        out["main"] = holm([t.compare(a, b) for a, b in MAIN])
        out["price"] = shown([(a, b, "late") for a, b in MAIN])
        out["pairs"] = shown([("by_phase", r, f) for r in rivals for f in ("reached", "late")] + [("by_outlet", "by_last"), ("forest_phase", "forest"), ("by_phase", "by_phase_full")])
        out["disagreements"] = {r: disagreements(t, "by_phase", r) for r in ("by_last", "by_outlet", "forest")}
        out["twins"] = twins(t)
    if module is not None and all(r in t.rows for r in EXTRA):
        out["extra"] = module.report(t, holm)
    out["by_phase_cells"] = by_phase_cells(t)
    out["relevance"] = relevance(t)
    out["decisions"] = decisions(data, module)
    if forecast is not None:
        out["forecast"] = against_forecast(t, forecast)
    if train is not None:
        out["retrained"] = retrained(t, samples(train))
    return out


def main():
    data, train, forecast = load(sys.argv[1], sys.argv[2]), None, None
    if "--train" in sys.argv:
        i = sys.argv.index("--train")
        train = load(sys.argv[i + 1], sys.argv[i + 2])
    if "--forecast" in sys.argv:
        forecast = json.loads(Path(sys.argv[sys.argv.index("--forecast") + 1]).read_text(encoding="utf-8"))
    text = json.dumps(report(data, train, forecast), ensure_ascii=False, indent=1) + "\n"
    if "--write" in sys.argv:
        Path(sys.argv[sys.argv.index("--write") + 1]).write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text)


if __name__ == "__main__":
    main()
