"""Paired comparison inside each triple of the stage-2 main run (standard library; input: recount_exec.json)."""
import json, sys
from collections import Counter
B = json.load(open(sys.argv[1], encoding="utf-8"))["blocks"]
T = {}
for b in B:
    T.setdefault(b["triple"], {})[b["mode"]] = b
view = {
    "proposal": lambda b: tuple(b["tasks"][s]["assigned"] for s in "AB"),
    "rotations_at_recipient": lambda b: tuple(b["tasks"][s]["rotations"] for s in "AB"),
    "switches_confirmed": lambda b: b["switches_confirmed"],
    "confirmation_on_time": lambda b: b["on_time"] and b["ack_ok"],
    "outcome_A": lambda b: b["tasks"]["A"]["outcome"], "outcome_B": lambda b: b["tasks"]["B"]["outcome"],
    "A_refusals_renewals_repeats": lambda b: tuple(b["tasks"]["A"][k] for k in ("refusals", "renewals", "repeats")),
    "B_refusals_renewals_repeats": lambda b: tuple(b["tasks"]["B"][k] for k in ("refusals", "renewals", "repeats")),
}
out = {"pairs": {}, "c2_by_mode": {}, "c2_triples": sorted(t for t, x in T.items() if x["K"]["cell"] == "c2")}
for a, c in (("K", "F"), ("K", "P"), ("P", "F")):
    for name, cells in (("all", None), ("c2", {"c2"})):
        tr = [x for x in T.values() if cells is None or x["K"]["cell"] in cells]
        out["pairs"][f"{a}-{c} {name}"] = {"triples": len(tr), **{k: sum(f(x[a]) != f(x[c]) for x in tr) for k, f in view.items()}}
for m in "KPF":
    bs = [x[m] for x in T.values() if x["K"]["cell"] == "c2"]
    out["c2_by_mode"][m] = {"blocks": len(bs), "B_delivered": sum(b["tasks"]["B"]["outcome"] == "delivered" for b in bs),
                            "A_delivered": sum(b["tasks"]["A"]["outcome"] == "delivered" for b in bs), "A_repeats": sum(b["tasks"]["A"]["repeats"] for b in bs),
                            "on_time": sum(b["on_time"] and b["ack_ok"] for b in bs),
                            "blocks_with_rotation_before_third": {s: sum(b["tasks"][s]["rotation_before_third"] is True for b in bs) for s in "AB"},
                            "label_B": dict(Counter(b["tasks"]["B"]["label"] or "none" for b in bs))}
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps(out, ensure_ascii=False, indent=1))
