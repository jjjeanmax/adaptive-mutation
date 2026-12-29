"""Independent recount of an executed run of pilot 76 (stage 1 or 2) from the raw journals, standard library only.

Outcome by the recipient journal: a task is delivered when its three parts are accepted within 3000 ms of its open record.
No program of the branch is imported. Usage: python recount_exec.py <evidence dir> <out.json>
"""
import json, sys, statistics as st
from collections import Counter, defaultdict
from pathlib import Path

ev = Path(sys.argv[1])
plan = json.loads((ev / "plan.json").read_text(encoding="utf-8"))
DEADLINE, DUE = 3_000_000_000, 250_000_000


def rows(p):
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]


def ms(x):
    return None if x is None else x / 1e6


blocks, problems = [], []
for tr in plan["triples"]:
    d = ev / f"triple-{tr['triple']:02d}"
    if not d.is_dir():
        problems.append(f"{d.name}: absent")
        continue
    co, rec = rows(d / "journals" / "coordinator.jsonl"), rows(next((d / "journals").glob("recipient-*.jsonl")))
    ct, ex = rows(next((d / "loop").glob("controller-*.jsonl"))), rows(next((d / "loop").glob("executor-*.jsonl")))
    for db in [r for r in co if r["event"] == "declare_block"]:
        b, mode = db["block"], db["pilot_mode"]
        k = {r["event"]: r for r in ct if r.get("block") == b}
        dec, ack = k["decision"], k.get("action_ack")
        obs = next(r for r in rec if r["event"] == "observe" and r.get("block") == b)
        p = dec["package"]["forecast"]["value_permille"]
        labels = {x["key"]: x for x in k["estimate"]["labels"]} if "estimate" in k else {}
        D = ack["perf_ns"] - k["decide_received"]["perf_ns"] if ack else None
        assigned = {a["key"]: a["action"] for a in dec["assigned"]}
        tasks = {}
        for dc in [r for r in co if r["event"] == "declare" and r.get("block") == b]:
            op, key, side = dc["operation"], dc["key"], "A" if dc["side"] == "regular" else "B"
            own = [r for r in rec if r.get("operation") == op]
            op_rec = next(r for r in own if r["event"] == "open")
            parts = {}
            for r in own:
                if r["event"] == "part" and r["perf_ns"] - op_rec["perf_ns"] <= DEADLINE:
                    parts.setdefault(r["part"], r)
            rot = [r for r in own if r["event"] == "rotation"]
            ref = [r for r in own if r["event"] == "refusal"]
            seen = [r for r in own if r["seq"] < obs["seq"]]
            probe = any(r["event"] == "probe" for r in seen)
            n_before = len({r["part"] for r in seen if r["event"] == "part"})
            repeat = [parts[r["part"]] for r in ref if r["part"] in parts and parts[r["part"]]["seq"] > r["seq"]]
            third = parts.get(3)
            want = assigned[key] == "switch_variant"
            if want != bool(rot) or any(r["decision_id"] != dec["decision_id"] for r in rot):
                problems.append(f"{d.name} {mode} {side}: assigned {assigned[key]}, rotations {len(rot)}")
            tasks[side] = {
                "outcome": "delivered" if len(parts) == 3 else "not_delivered", "assigned": assigned[key],
                "reference": "active" if probe and n_before < 3 else "quiet",
                "label": labels.get(key, {}).get("label"), "reason": labels.get(key, {}).get("reason"),
                "age_bound_ms": ms(labels.get(key, {}).get("age_bound_ns")),
                "lines": sum(1 for r in seen if r["event"] == "line"), "rotations": len(rot), "refusals": len(ref),
                "renewals": sum(1 for r in own if r["event"] == "renewal"), "repeats": len(repeat),
                "recovery_ms": [ms(q["perf_ns"] - r["perf_ns"]) for r, q in zip(ref, repeat)],
                "rotation_before_third": None if not rot else (third is None or rot[0]["seq"] < third["seq"]),
            }
        conf = [r for r in (ack or {}).get("results", []) if r["action"] == "switch_variant"]
        blocks.append({
            "triple": tr["triple"], "cell": db["cell"], "mode": mode, "b_state": tr["b_state"], "rate": tr["rate"], "p": p,
            "D_ms": ms(D), "ack_ok": bool(ack) and ack["reply_status"] == "ok", "on_time": D is not None and D <= DUE,
            "switches_assigned": sum(a == "switch_variant" for a in assigned.values()),
            "switches_confirmed": sum(r["confirmed"] is True for r in conf),
            "changed_against_K": any(a != "no_change" for a in assigned.values()),
            "to_decision_ms": ms(dec["perf_ns"] - k["decide_received"]["perf_ns"]),
            "send_ms": ms(k["estimate"]["send_elapsed_ns"]) if "estimate" in k else None, "tasks": tasks})


def rng(v):
    v = [x for x in v if x is not None]
    return {"min": round(min(v), 1), "median": round(st.median(v), 1), "max": round(max(v), 1), "n": len(v)} if v else None


S = {"stage": plan["stage"], "blocks": len(blocks), "problems": problems, "cells": defaultdict(dict)}
for c in sorted({b["cell"] for b in blocks}):
    for m in plan["modes"]:
        bs = [b for b in blocks if b["cell"] == c and b["mode"] == m]
        T = lambda s, f: [f(b["tasks"][s]) for b in bs]
        S["cells"][c][m] = {
            "blocks": len(bs), "A": dict(Counter(T("A", lambda t: t["outcome"]))), "B": dict(Counter(T("B", lambda t: t["outcome"]))),
            "A_refusals": sum(T("A", lambda t: t["refusals"])), "A_renewals": sum(T("A", lambda t: t["renewals"])),
            "A_repeats": sum(T("A", lambda t: t["repeats"])), "B_refusals": sum(T("B", lambda t: t["refusals"])),
            "recovery_ms": rng([x for t in T("A", lambda t: t["recovery_ms"]) for x in t]),
            "D_ms": rng([b["D_ms"] for b in bs]), "on_time": sum(b["on_time"] and b["ack_ok"] for b in bs),
            "switches_assigned": sum(b["switches_assigned"] for b in bs), "switches_confirmed": sum(b["switches_confirmed"] for b in bs),
            "rotations_before_third": sum(t["rotation_before_third"] is True for b in bs for t in b["tasks"].values()),
            "changed_against_K": sum(b["changed_against_K"] for b in bs),
            "label_A": dict(Counter(str(x) for x in T("A", lambda t: t["label"]))), "label_B": dict(Counter(str(x) for x in T("B", lambda t: t["label"]))),
            "reference_B": dict(Counter(T("B", lambda t: t["reference"]))), "lines_A": dict(Counter(T("A", lambda t: t["lines"]))), "lines_B": dict(Counter(T("B", lambda t: t["lines"])))}
Path(sys.argv[2]).write_text(json.dumps({"summary": S, "blocks": blocks}, ensure_ascii=False, indent=1), encoding="utf-8")
print("blocks", len(blocks), "problems", len(problems), problems[:3])
for c, x in S["cells"].items():
    for m, y in x.items():
        print(c, m, "A", y["A"], "B", y["B"], "| A 410/renew/repeat", y["A_refusals"], y["A_renewals"], y["A_repeats"], "rec", y["recovery_ms"], "| D", y["D_ms"], "on_time", y["on_time"],
              "| sw", y["switches_assigned"], "conf", y["switches_confirmed"], "before3", y["rotations_before_third"], "| changed", y["changed_against_K"], "| lab B", y["label_B"], "lines", y["lines_A"], y["lines_B"])
