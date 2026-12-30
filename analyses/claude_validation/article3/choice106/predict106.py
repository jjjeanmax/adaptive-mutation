"""Решения правил, обучение соперников и предсказания расчётной модели до опыта.

python predict106.py [--write]            общие предсказания, predictions106.json
python predict106.py blocks ПЛАН.json ВЫХОД.json   предсказание исхода каждого запуска проверочной части

Дополнительные правила r1, r2 и r3 берутся из отдельного файла, если путь к нему задан в CHOICE106_EXTRA.
Записей стенда программа не читает.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from multiprocessing import Pool
from pathlib import Path

import learn106
import plan106
import rules106
import sim106
from plan106 import KINDS, NAMES, SETS, label
from sim106 import WINDOW

HERE = Path(__file__).resolve().parent
CONSTANT = tuple(NAMES)                                          # восемь постоянных наборов, none и все три вида
EVERY = label(KINDS)
SINGLE = tuple(label((k,)) for k in KINDS)
DIRECT = ("by_last", "by_outlet", "by_phase", "by_cover")
TRAINED = ("forest",)
EXTRA = ("r1", "r2", "r3")
LIVE = CONSTANT + DIRECT + TRAINED + EXTRA                       # исполняются на стенде
LINES = ("lot", "table", "forest_phase", "by_all", "by_last_done", "by_used", "by_article", "by_phase_spare", "by_phase_full")   # расчётные строки


def extra():
    """Модуль дополнительных правил и его контрольная сумма или (None, None)."""
    path = os.environ.get("CHOICE106_EXTRA")
    if not path:
        return None, None
    spec = importlib.util.spec_from_file_location("choice106_extra", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, hashlib.sha256(Path(path).read_bytes()).hexdigest()


def view(events, config, marked, lot, full=None):
    """Всё, что доступно правилу в момент решения; full есть только в расчётных строках."""
    return {"events": events, "config": config, "marked": marked, "lot": list(lot), "state": rules106.known(events, config, marked), "full": full}


def choose(rule, v, trained, module=None):
    """Набор изменений, который выбирает правило."""
    if rule in NAMES:
        return NAMES[rule]
    state, config, lot = v["state"], v["config"], v["lot"]
    if rule in EXTRA:
        return tuple(module.act(rule, v, trained["extra"]))
    if rule == "lot":
        return (lot[0],)
    if rule == "table":
        return (trained["table"][rules106.phase(state) or "none"],)
    if rule in ("forest", "forest_phase"):
        return (learn106.by_forest(trained[rule], state, config, lot, rule == "forest_phase"),)
    if rule == "by_phase_full":                                  # та же фаза по журналу без потерь и задержек
        return (rules106.by_phase(rules106.known(v["full"], config, v["marked"]), config, lot),)
    chosen = getattr(rules106, rule)(state, config, lot)
    return tuple(chosen) if rule == "by_cover" else (chosen,)


def respond(plan):
    """Исходы всех постоянных наборов в условном времени и наблюдение, одинаковое для всех правил."""
    when, keep, goal, late = sim106.moment(plan), {}, {}, {}
    for name, kinds in NAMES.items():
        def decide(events, config, kinds=kinds):
            keep["events"], keep["config"] = events, config
            return kinds
        result = sim106.run(plan, when, decide)
        goal[name], late[name] = sim106.goal_time(plan, result), sim106.late_records(plan, result["given"]["r"])[0]
        if not kinds:
            full = result["events"]
    return sample(plan, when, keep["events"], full, keep["config"], "x", "r", goal, late)


def sample(plan, when, events, full, config, marked, regular, goal, late):
    out = {"plan": plan, "when": when, "events": events, "full": full, "config": config, "marked": marked, "regular": regular, "goal": goal, "late": late,
           "reached": {k: int(v is not None and v <= when + WINDOW) for k, v in goal.items()}}
    out["view"] = view(events, config, marked, plan["lot"], [e for e in full if e["at"] <= when])
    out["state"] = out["view"]["state"]
    return out


def fit(samples, seed, module=None):
    """Обучение по блокам, где исполнены none и три одиночных изменения."""
    out = {"table": learn106.table(samples), "forest": learn106.forest(samples, False, seed), "forest_phase": learn106.forest(samples, True, seed)}
    if module is not None:
        out["extra"] = module.fit(samples)
    return out


def _one(job):
    samples, seed, test = job
    module, _ = extra()
    trained = fit(samples, seed, module)
    return {r: [label(choose(r, s["view"], trained, module)) for s in test] for r in LIVE + LINES if module is not None or r not in EXTRA}


def main():
    module, digest = extra()
    with Pool(12) as pool:
        test = pool.map(respond, plan106.blocks("model-test", ("home", "other"), 20), chunksize=20)
        train = [pool.map(respond, plan106.blocks(f"model-train-{i}", ("home",), 2), chunksize=20) for i in range(10)]
        acts = pool.map(_one, [(t, str(i), test) for i, t in enumerate(train)], chunksize=1)
    out = {"window_ms": WINDOW, "blocks": len(test), "training_sets": len(train), "training_blocks": len(train[0]), "extra_sha256": digest, "rules": {}}
    for rule in acts[0]:
        sets = [a[rule] for a in acts]
        cells = {}
        for name, take in (("all", lambda s: True), ("home", lambda s: s["plan"]["environment"] == "home"), ("other", lambda s: s["plan"]["environment"] == "other"),
                           ("short", lambda s: s["plan"]["length"] == "short"), ("long", lambda s: s["plan"]["length"] == "long")):
            part = [i for i, s in enumerate(test) if take(s)]
            cells[name] = round(sum(test[i]["reached"][a[i]] for a in sets for i in part) / len(part) / len(sets), 4)
        shares = [sum(s["reached"][x] for s, x in zip(test, a)) / len(test) for a in sets]
        out["rules"][rule] = {"reached": cells, "reached_range": [round(min(shares), 4), round(max(shares), 4)],
                              "late": round(sum(s["late"][x] for a in sets for s, x in zip(test, a)) / len(test) / len(sets), 3),
                              "changes": round(sum(len(NAMES[x]) for a in sets for x in a) / len(test) / len(sets), 3)}
    text = json.dumps(out, ensure_ascii=False, indent=1) + "\n"
    if "--write" in sys.argv:
        (HERE / "predictions106.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


def blocks(source, target):
    """Предсказание для каждого блока проверочной части: исход каждого набора и решение каждого правила."""
    job = json.loads(Path(source).read_text(encoding="utf-8"))
    module, digest = extra()
    if job["trained"].get("extra") is not None and digest != job["extra_sha256"]:
        raise ValueError("контрольная сумма дополнительных правил не совпадает с планом")
    with Pool(12) as pool:
        samples = pool.map(respond, job["blocks"], chunksize=20)
    rules = [r for r in LIVE + LINES if module is not None or r not in EXTRA]
    out = [{"block": s["plan"]["number"], "goal": {k: None if v is None else round(v, 2) for k, v in s["goal"].items()}, "late": s["late"],
            "actions": {r: label(choose(r, s["view"], job["trained"], module)) for r in rules}} for s in samples]
    raw = (json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    Path(target).write_bytes(raw)
    print(target, hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    if sys.argv[1:2] == ["blocks"]:
        blocks(sys.argv[2], sys.argv[3])
    else:
        main()
