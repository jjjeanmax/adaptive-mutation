"""Independent recount of a stage-2 run of pilot 76 from the raw journals (standard library only).

No program of the branch is imported. Usage: python recount_stage2.py <evidence dir> <out.json>
"""
import json, sys, statistics as st
from collections import Counter, defaultdict
from pathlib import Path

ev = Path(sys.argv[1])
plan = json.loads((ev / "plan.json").read_text(encoding="utf-8"))


def rows(p):
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]


def act(policy, p, phase):
    if policy == "K":
        return "no_change"
    if policy == "P":
        return "switch_variant" if p >= 500 else "no_change"
    return "switch_variant" if p >= 500 and phase == "active" else "no_change"


blocks, problems = [], []
for tr in plan["triples"]:
    d = ev / f"triple-{tr['triple']:02d}"
    if not d.is_dir():
        problems.append(f"{d.name}: absent")
        continue
    co = rows(d / "journals" / "coordinator.jsonl")
    rec = rows(next((d / "journals").glob("recipient-*.jsonl")))
    ct = rows(next((d / "loop").glob("controller-*.jsonl")))
    ex = rows(next((d / "loop").glob("executor-*.jsonl")))
    sv = rows(next((d / "journals").glob("service-*.jsonl")))
    for db in [r for r in co if r["event"] == "declare_block"]:
        b = db["block"]
        c = {r["event"]: r for r in co if r.get("block") == b and r["event"] in
             ("block_start", "background_go", "estimator_prepare_reply", "clients_go", "clock_start_reply")}
        go = [r["seq"] for r in co if r["event"] == "go_sent" and r.get("block") == b]
        k = {r["event"]: r for r in ct if r.get("block") == b}
        obs = next(r for r in rec if r["event"] == "observe" and r.get("block") == b)
        dec = k["decision"]
        est = k.get("estimate")
        p = dec["package"]["forecast"]["value_permille"]
        lo, hi = (dec["package"]["forecast"][x] for x in ("interval_low_permille", "interval_high_permille"))
        labels = {x["key"]: x for x in (est or {}).get("labels", [])}
        cnt = next((r for r in sv if r["event"] == "count" and r.get("block") == b), None)
        tasks = {}
        for dc in [r for r in co if r["event"] == "declare" and r.get("block") == b]:
            op, key = dc["operation"], dc["key"]
            seen = [r for r in rec if r.get("operation") == op and r["seq"] < obs["seq"]]
            probe = any(r["event"] == "probe" for r in seen)
            parts = len({r["part"] for r in seen if r["event"] == "part"})
            lines = sum(1 for r in seen if r["event"] == "line")
            shadow = {s["mode"]: next(a for a in s["actions"] if a["key"] == key) for s in dec["shadow"]}
            lab = labels.get(key, {})
            for m in ("K", "P", "F"):
                phase = lab.get("label") if m == "F" else None
                if shadow[m]["action"] != act(m, p, phase) or shadow[m]["phase"] != phase:
                    problems.append(f"{d.name} {b[:8]} {m}: shadow {shadow[m]} against own rule")
            tasks["A" if dc["side"] == "regular" else "B"] = {
                "reference": "active" if probe and parts < 3 else "quiet",
                "parts": parts, "probe": probe, "lines": lines,
                "label": lab.get("label"), "reason": lab.get("reason", "no_estimate_record"),
                "age_bound_ms": lab.get("age_bound_ns", 0) / 1e6 if lab.get("age_bound_ns") is not None else None,
                "actions": {m: shadow[m]["action"] for m in shadow},
            }
        order_ok = (c["estimator_prepare_reply"]["ready"] is True
                    and c["estimator_prepare_reply"]["seq"] < c["block_start"]["seq"]
                    and c["estimator_prepare_reply"]["seq"] < c["background_go"]["seq"]
                    and all(c["clock_start_reply"]["seq"] < g < c["clients_go"]["seq"] for g in go))
        t0 = k["decide_received"]["perf_ns"]
        blocks.append({
            "triple": tr["triple"], "cell": db["cell"], "mode": db["pilot_mode"], "b_state": tr["b_state"],
            "rate": tr["rate"], "target": tr["target_side"], "p": p, "interval": [lo, hi],
            "side_ok": ("high" if p >= 500 else "low") == tr["target_side"],
            "clear": (lo >= 500) if tr["target_side"] == "high" else (hi < 500),
            "count": cnt["accepts"] if cnt and "accepts" in cnt else None,
            "tasks": tasks, "estimate_status": est["status"] if est else None,
            "send_ms": est["send_elapsed_ns"] / 1e6 if est else None,
            "estimate_age_ms": est["elapsed_ns"] / 1e6 if est else None,
            "prepare_ms": k["estimator_prepare"]["elapsed_ns"] / 1e6,
            "decision_ms": (dec["perf_ns"] - t0) / 1e6,
            "end_ms": (k["not_executed"]["perf_ns"] - t0) / 1e6 if "not_executed" in k else None,
            "bridge_order_ok": order_ok, "execute": dec["execute"],
            "rotations": sum(1 for r in rec if r["event"] == "rotation" and r.get("block") == b),
            "executor_events": sorted({r["event"] for r in ex}),
        })


def rng(v):
    v = [x for x in v if x is not None]
    return {"min": round(min(v), 1), "median": round(st.median(v), 1), "max": round(max(v), 1), "n": len(v)} if v else None


out = {"plan": {"stage": plan["stage"], "triples": len(plan["triples"])}, "blocks": len(blocks), "problems": problems, "cells": {}}
for cell in sorted({b["cell"] for b in blocks}):
    bs = [b for b in blocks if b["cell"] == cell]
    x = {"b_state": bs[0]["b_state"], "rate": bs[0]["rate"], "blocks": len(bs),
         "side_ok": sum(b["side_ok"] for b in bs), "interval_clear": sum(b["clear"] for b in bs),
         "p": [min(b["p"] for b in bs), max(b["p"] for b in bs)],
         "estimate_status": dict(Counter(str(b["estimate_status"]) for b in bs)),
         "bridge_order_ok": sum(b["bridge_order_ok"] for b in bs),
         "not_executed": sum(b["end_ms"] is not None for b in bs), "rotations": sum(b["rotations"] for b in bs),
         "send_ms": rng([b["send_ms"] for b in bs]), "age_ms": rng([b["estimate_age_ms"] for b in bs]),
         "age_bound_ms": rng([t["age_bound_ms"] for b in bs for t in b["tasks"].values()]),
         "prepare_ms": rng([b["prepare_ms"] for b in bs]), "decision_ms": rng([b["decision_ms"] for b in bs]),
         "end_ms": rng([b["end_ms"] for b in bs]), "over_250": sum((b["end_ms"] or 0) > 250 for b in bs)}
    for side in ("A", "B"):
        ts = [b["tasks"][side] for b in bs]
        x[side] = {"reference_x_label": dict(Counter(f"{t['reference']}|{t['label']}" for t in ts)),
                   "reasons": dict(Counter(f"{t['label']}:{t['reason']}" for t in ts)),
                   "lines_before_cut": dict(Counter(t["lines"] for t in ts))}
    pairs = Counter()
    can, dep = 0, 0
    for b in bs:
        high = b["p"] >= 500
        can += high
        dep += any(high and t["label"] == "active" for t in b["tasks"].values())
        for t in b["tasks"].values():
            a = t["actions"]
            pairs["K-P"] += a["K"] != a["P"]; pairs["K-F"] += a["K"] != a["F"]; pairs["P-F"] += a["P"] != a["F"]
    x["shadow_differ_of_tasks"] = {k: [pairs[k], 2 * len(bs)] for k in ("K-P", "K-F", "P-F")}
    x["blocks_where_label_could_matter"] = can
    x["blocks_where_label_changed_F"] = dep
    x["F_if_reference_known"] = {s: sum(b["p"] >= 500 and b["tasks"][s]["reference"] == "active" for b in bs) for s in ("A", "B")}
    out["cells"][cell] = x
Path(sys.argv[2]).write_text(json.dumps({"summary": out, "blocks": blocks}, ensure_ascii=False, indent=1), encoding="utf-8")
print(json.dumps(out, ensure_ascii=False, indent=1))
