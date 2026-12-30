"""Решения политик и предсказания расчётной модели до опыта.

python predict110.py [--write]                     ожидаемые доли по 20 повторам плана, predictions110.json
python predict110.py blocks ПЛАН.json ВЫХОД.json   предсказание исхода каждого запуска плана

Записей стенда программа не читает.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from multiprocessing import Pool
from pathlib import Path

import plan110
import rules106
import sim110
from plan110 import KINDS, NAMES, OLD, SETS, initial, label
from sim110 import APPLY, HORIZON, SERVE, WINDOW

HERE = Path(__file__).resolve().parent
CONSTANT = ("none", "address", "place", label(OLD), label(KINDS))
CHOSEN = ("lot", "by_outlet", "by_phase", "by_phase_hidden", "by_phase3")
LIVE = CONSTANT + CHOSEN                                          # десять политик, все исполняются на стенде
ACTIONS = CONSTANT + ("path", "key")                              # все действия, возможные у этих политик
TRIALS = 20                                                       # повторов плана в сводке


def _three():
    """Тот же файл правил, загруженный второй раз с прежними тремя видами."""
    spec = importlib.util.spec_from_file_location("rules106_three", HERE / "rules106.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.KINDS, module.SETS = OLD, tuple(s for s in SETS if set(s) <= set(OLD))
    return module


rules3 = _three()


def without_place(events, config):
    """Неполный перечень зависимостей: вид place вычеркнут из путей, версий и записей журнала."""
    return ([{**e, "versions": [{k: x for k, x in v.items() if k != "place"} for v in e["versions"]]} for e in events],
            {"paths": {r: [[k for k in path if k != "place"] for path in ways] for r, ways in config["paths"].items()},
             "version": {k: config["version"][k] for k in OLD}})


def view(events, config, marked, lot):
    """Всё, что доступно правилу в момент решения."""
    events3, config3 = without_place(events, config)
    return {"config": config, "lot": list(lot), "state": rules106.known(events, config, marked),
            "config3": config3, "lot3": [k for k in lot if k != "place"], "state3": rules3.known(events3, config3, marked)}


def choose(rule, v):
    """Набор изменений, который выбирает политика."""
    if rule in NAMES:
        return NAMES[rule]
    if rule == "lot":
        return (v["lot"][0],)
    if rule == "by_phase_hidden":                    # скрыта только связь объекта со службой: действий по-прежнему четыре, жребий тот же
        return (rules106.by_phase(v["state3"], v["config3"], v["lot"]),)
    if rule == "by_phase3":                          # скрыта связь и недоступна сама смена службы
        return (rules3.by_phase(v["state3"], v["config3"], v["lot3"]),)
    return (getattr(rules106, rule)(v["state"], v["config"], v["lot"]),)


def respond(plan):
    """Все запуски блока в условном времени: исход каждого действия и решение каждой политики."""
    when, keep, out = plan["when"] if "when" in plan else sim110.moment(plan), {}, {}
    for name in ACTIONS:
        def decide(events, config, kinds=NAMES[name]):
            keep["events"], keep["config"] = events, config
            return kinds
        result = sim110.run(plan, when, decide)
        late, due = sim110.late_records(plan, result["given"]["r"])
        out[name] = {"goal": sim110.goal_time(plan, result), "late": late, "due": due}
        if name == "none":
            track = [e for e in result["events"] if e["session"] == "x"]
    v = view(keep["events"], keep["config"], "x", plan["lot"])
    return {"plan": plan, "when": when, "out": out, "track": track, "phase": rules106.phase(v["state"]),
            "actions": {r: label(choose(r, v)) for r in LIVE}}


def rows(samples):
    """Строки запусков в том же виде, что у score110.load."""
    from score110 import reliance
    out = {}
    for s in samples:
        for rule, action in s["actions"].items():
            r = s["out"][action]
            in_end = r["goal"] is not None and r["goal"] <= HORIZON
            out[s["plan"]["number"], rule] = {**r, "in_end": int(in_end), "in_time": int(in_end and r["goal"] <= s["when"] + WINDOW), "action": action,
                                              "later": reliance(s["track"], s["when"] + APPLY - SERVE) if rule == "none" else None}
    return out


def main():
    import score110
    with Pool(6) as pool:
        trials = [pool.map(respond, plan110.blocks(f"model-{i}"), chunksize=24) for i in range(TRIALS)]
    tables = [score110.Table({s["plan"]["number"]: s["plan"] for s in t}, rows(t)) for t in trials]
    size = TRIALS * len(trials[0])

    def share(rule, take, field="in_time"):
        picked = [t.rows[b, rule][field] for t in tables for b in t.blocks if take(t.plans[b])]
        return {"blocks": len(picked), "share": round(sum(picked) / len(picked), 4)}
    cuts = {"all": lambda p: True, **{f"group={g}": lambda p, g=g: p["group"] == g for g in ("only", "mixed", "without")},
            **{f"probe={q}": lambda p, q=q: p["probe"] == q for q in (False, True)}, **{f"length={n}": lambda p, n=n: p["length"] == n for n in ("short", "long")},
            **{f"group={g},probe={q}": lambda p, g=g, q=q: p["group"] == g and p["probe"] == q for g in ("only", "mixed", "without") for q in (False, True)}}
    out = {"window_ms": WINDOW, "trials": TRIALS, "blocks": size, "policies": {}, "main": [], "same": {}, "phases": {}}
    for rule in LIVE:
        out["policies"][rule] = {"in_time": {name: share(rule, take)["share"] for name, take in cuts.items()}, "in_end": share(rule, cuts["all"], "in_end")["share"],
                                 "late": round(sum(t.rows[b, rule]["late"] for t in tables for b in t.blocks) / size, 3),
                                 "actions": {a: sum(t.rows[b, rule]["action"] == a for t in tables for b in t.blocks) for a in ACTIONS if any(t.rows[b, rule]["action"] == a for t in tables for b in t.blocks)}}
    out["cells"] = {name: share("none", take)["blocks"] for name, take in cuts.items()}
    mains, sames = [t.main() for t in tables], [t.same() for t in tables]
    for i, first in enumerate(mains[0]):
        row = {k: first[k] for k in ("id", "first", "second") if k in first}
        for field in ("less", "more") if i < 4 else ("without_probe", "with_probe"):
            row[field] = [m[i][field] for m in mains]
        row["significant_trials"], row["p_holm_max"] = sum(m[i]["p_holm"] < 0.05 for m in mains), max(m[i]["p_holm"] for m in mains)
        out["main"].append(row)
    for name in sames[0]:
        out["same"][name] = {"pairs": [s[name]["pairs"] for s in sames], "different": [s[name]["different"] for s in sames], "upper_max": max(s[name]["upper95"] for s in sames)}
    insides = [t.inside() for t in tables]
    out["inside"] = [{**{k: first[k] for k in ("second", "group", "probe")}, **{k: [m[i][k] for m in insides] for k in ("blocks", "less", "more", "idle")}} for i, first in enumerate(insides[0])]
    for q in sorted({str(s["phase"]) for t in trials for s in t}):
        out["phases"][q] = sum(str(s["phase"]) == q for t in trials for s in t)
    text = json.dumps(out, ensure_ascii=False, indent=1) + "\n"
    if "--write" in sys.argv:
        (HERE / "predictions110.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


def blocks(source, target):
    """Предсказание для каждого блока плана: исход каждого действия и решение каждой политики."""
    job = json.loads(Path(source).read_text(encoding="utf-8"))
    with Pool(6) as pool:
        samples = pool.map(respond, job["blocks"], chunksize=20)
    out = [{"block": s["plan"]["number"], "goal": {k: None if r["goal"] is None else round(r["goal"], 2) for k, r in s["out"].items()},
            "late": {k: r["late"] for k, r in s["out"].items()}, "actions": s["actions"]} for s in samples]
    raw = (json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    Path(target).write_bytes(raw)
    print(Path(target).name, len(out), hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    if sys.argv[1:2] == ["blocks"]:
        blocks(sys.argv[2], sys.argv[3])
    else:
        main()
