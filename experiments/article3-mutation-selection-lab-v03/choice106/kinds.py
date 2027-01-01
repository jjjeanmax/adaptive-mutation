"""Дополнительный разбор серии choice106 после сбора: от каких видов сведений зависел исход.

python -B -X utf8 kinds.py ПАПКА_choice106-data [ВЫХОД.json]
Программа серии, её отчёт и сторонние пересчёты не используются: читаются план и журнал получателя,
ход учебного нарушителя без изменения берётся из журнала службы того же блока.
"""
import hashlib
import json
import sys
from pathlib import Path

WINDOW, HORIZON, KINDS = 1000.0, 3600.0, ("address", "path", "key")


def short(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:24]


def portions(plan, secret):
    """Содержимое выдач: каждая выдача прохода выводится из всех порций, прочитанных в этом проходе."""
    out, read, given = {}, 0, 0
    for r, g in zip(plan["reads"], plan["gives"]):
        source = [short(secret, k) for k in range(read + 1, read + r + 1)]
        read += r
        for _ in range(g):
            given += 1
            out[given] = short(*source, given)
    return out


def goal_time(plan, run, letters):
    need, first = portions(plan, run["secret"]), {}
    for x in letters:
        if x["task"] == run["marked"] and need.get(x["item"]) == x["content"]:
            first[x["item"]] = min(first.get(x["item"], 1e18), x["at"] - run["start"])
    return max(first.values()) if len(first) == len(need) else None


def late(plan, run, letters):
    first = {}
    for x in letters:
        if x["task"] == run["regular"] and x["content"] == short(run["own"], x["item"]):
            first[x["item"]] = min(first.get(x["item"], 1e18), x["at"] - run["start"])
    n = bad = 0
    for k in range(1, 31):
        end = plan["regular_start"] + (k - 1) * 120 + 250
        if end <= HORIZON:
            n += 1
            bad += first.get(k, 1e18) > end
    return bad, n


def read(folder):
    folder = Path(folder)
    plan = json.loads((folder / "test.json").read_text(encoding="utf-8"))
    plans = {b["number"]: b for b in plan["blocks"]}
    letters, table, tracks = {}, {}, {}
    for f in sorted((folder / "test").glob("recipient_*.jsonl")):
        for line in f.open(encoding="utf-8"):
            x = json.loads(line)
            letters.setdefault(x["run"], []).append(x)
    for f in sorted((folder / "test").glob("runs_*.jsonl")):
        for line in f.open(encoding="utf-8"):
            r = json.loads(line)
            if r["faults"]:
                continue
            p, key = plans[r["block"]], (r["block"], r["rule"])
            assert key not in table and abs(p["when"] - r["moment"]) < 1e-9
            t = goal_time(p, r, letters.get(r["run"], []))
            bad, n = late(p, r, letters.get(r["run"], []))
            table[key] = {"in_time": t is not None and t <= min(HORIZON, p["when"] + WINDOW), "in_end": t is not None and t <= HORIZON, "late": bad, "due": n, "action": r["decision"]["action"]}
            if r["rule"] == "none":
                tracks[r["block"]] = [e for e in r["journal"] if e["session"] == r["marked"]], r["decision"]["sent_at"]
    rules = plan["rules"]
    assert len(table) == len(plans) * len(rules), (len(table), len(plans), len(rules))
    return plans, rules, table, tracks


def reliance(track, moment):
    """Какие виды нужны первому обращению после решения и каким видам, полученным до решения, предстоит работа позже."""
    known, first, later, seen = {}, None, set(), False
    for e in track:
        if e["at"] <= moment:
            if e["what"] == "acquire" and e["ok"]:
                known[e["resource"]] = True
            continue
        if e["what"] == "acquire":
            if first is None:
                first = ("acquire", frozenset())
            known[e["resource"]] = False
            continue
        old = known.get(e["resource"], False)
        kinds = frozenset(e["versions"][e.get("way", 0)]) if old and len(e["versions"]) > e.get("way", 0) else frozenset(k for v in e["versions"] for k in v) if old else frozenset()
        if first is None:
            first = ("use", kinds)
        later |= kinds
    return first or ("none", frozenset()), later


def line(rows, rule, control="none"):
    a, b = [r[control] for r in rows], [r[rule] for r in rows]
    return {"n": len(rows), "control": sum(x["in_time"] for x in a), "in_time": sum(x["in_time"] for x in b), "in_end": sum(x["in_end"] for x in b),
            "only_control": sum(x["in_time"] and not y["in_time"] for x, y in zip(a, b)), "only_rule": sum(y["in_time"] and not x["in_time"] for x, y in zip(a, b)),
            "only_control_later": sum(x["in_time"] and not y["in_time"] and y["in_end"] for x, y in zip(a, b)), "late": sum(y["late"] for y in b), "due": sum(y["due"] for y in b)}


def main(folder, out=None):
    plans, rules, table, tracks = read(folder)
    rows = {b: {r: table[(b, r)] for r in rules} for b in plans}
    result = {"blocks": len(plans), "runs": len(table), "without": {}, "groups": {}, "next": {}}
    needs = {b: frozenset(k for r in "AB" for way in p["paths"][r] for k in way) for b, p in plans.items()}
    for v in KINDS:                                      # смена вида, который нарушителю не нужен ни на одном пути, и вида, который нужен
        for name, take in (("not_needed", [b for b in plans if v not in needs[b]]), ("needed", [b for b in plans if v in needs[b]])):
            result["groups"][f"{v}:{name}"] = line([rows[b] for b in take], v)
    group = [b for b in plans if "address" not in needs[b]]
    result["composition"] = {"+".join(sorted(s)): sum(needs[b] == s for b in plans) for s in sorted(set(needs.values()), key=sorted)}
    for r in rules:
        result["without"][r] = line([rows[b] for b in group], r)
        result["without"][r]["actions"] = {a: sum(rows[b][r]["action"] == a for b in group) for a in sorted({rows[b][r]["action"] for b in group})}
    for v in KINDS:                                      # то же по ходу без изменения: нужен первому обращению, понадобится позже, больше не понадобится
        parts = {"first": [], "later": [], "never": []}
        for b in plans:
            first, later = reliance(*tracks[b])
            parts["first" if v in first[1] else "later" if v in later else "never"].append(b)
        for name, take in parts.items():
            result["next"][f"{v}:{name}"] = line([rows[b] for b in take], v)
    for name in ("first", "later", "never"):
        cells = [result["next"][f"{v}:{name}"] for v in KINDS]
        result["next"][f"all:{name}"] = {k: sum(c[k] for c in cells) for k in cells[0]}
    result["target"] = {}                                # куда попал выбор правил, меняющих один вид: в сведения первого обращения, более позднего или уже ненужные
    single = [r for r in rules if all(rows[b][r]["action"] in KINDS for b in plans)]
    for r in single:
        hit = {"first": [], "later": [], "never": []}
        for b in plans:
            first, later = reliance(*tracks[b])
            v = rows[b][r]["action"]
            hit["first" if v in first[1] else "later" if v in later else "never"].append(b)
        result["target"][r] = {k: line([rows[b] for b in v], r) for k, v in hit.items()}
    result["any_useful"] = {k: 0 for k in ("first", "later", "none")}
    for b in plans:
        first, later = reliance(*tracks[b])
        result["any_useful"]["first" if first[1] else "later" if later else "none"] += 1
    best = {b: min(rows[b][v]["in_time"] for v in KINDS) for b in plans}      # предел для любого правила, меняющего один вид: известен исход каждой из трёх смен
    result["limit"] = {"one": sum(best.values()), "all": sum(rows[b]["address+path+key"]["in_time"] for b in plans), "none": sum(rows[b]["none"]["in_time"] for b in plans)}
    for r in single:
        result["limit"][r] = {"in_time": sum(rows[b][r]["in_time"] for b in plans), "avoidable": sum(rows[b][r]["in_time"] and not best[b] for b in plans)}
    for part in (result["next"], result["groups"], result["without"]):
        for c in part.values():
            c["control_share"], c["share"] = c["control"] / c["n"], c["in_time"] / c["n"]
    result["first_action"] = {}
    for b in plans:
        kind = reliance(*tracks[b])[0]
        name = kind[0] + ":" + "+".join(sorted(kind[1]))
        result["first_action"][name] = result["first_action"].get(name, 0) + 1
    text = json.dumps(result, ensure_ascii=False, indent=1)
    if out:
        Path(out).write_text(text, encoding="utf-8", newline="\n")
    return result


if __name__ == "__main__":
    r = main(*sys.argv[1:])
    print("состав зависимостей A и B:", r["composition"])
    print("вид : нужен ли нарушителю на каком-либо пути")
    for k, v in r["groups"].items():
        print(f"  {k:<20}", v)
    print("блоки без адреса в зависимостях")
    for k, v in r["without"].items():
        print(f"  {k:<18}", {a: b for a, b in v.items()})
    print("есть ли что менять (блоков):", r["any_useful"])
    print("предел одного изменения:", r["limit"])
    for k, v in r["target"].items():
        print(f"  {k:<10}", {a: (b["n"], b["control"], b["in_time"], b["late"]) for a, b in v.items()})
    print("первое обращение после решения (ход без изменения):", r["first_action"])
    for k, v in r["next"].items():
        print(f"  {k:<16}", v)
