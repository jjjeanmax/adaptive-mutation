"""Independent offline integer-program check of limits68. Optional SciPy."""
import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import lil_matrix

HOME = Path(__file__).parent


def groups(name, state):
    base = HOME / name / "full"

    def stream(file):
        with gzip.open(base / (file + ".jsonl.gz")) as fd:
            yield from map(json.loads, fd)

    with gzip.open(base / "plan.json.gz") as fd:
        plan = json.load(fd)
    outcomes = defaultdict(Counter)
    credits = defaultdict(Counter)
    owner = stream("owner")
    recipient = stream("receiver")
    for e in stream("observed"):
        assigned = [next(owner), next(owner)]
        effects = [next(recipient), next(recipient)]
        i = e["index"]
        k = plan["lanes"][i]
        if state in ("missing","changed","intact") and plan["plan"][i][-1] != state:
            continue
        p = e["input"][k]
        current = e.get("snapshots", e.get("latest"))[k]
        tags = defaultdict(list)
        for tag in ("budget", "route", "allowed"):
            for unit in p.get(tag) or []:
                tags[unit].append(tag)
        for tag, unit in (("payee", p["destination"]), ("request", p["need"]),
                          ("active", current["unit"])):
            if unit is not None:
                tags[unit].append(tag)
        past = []
        if state in ("history", "ordered"):
            initial = e.get("prior", e.get("snapshots"))[k]
            if initial["unit"] is not None:
                tags[initial["unit"]].append("initial")
            past.append(initial["reason"])
        names = sorted(tuple(tags[u]) for u in p["accounts"])
        bits = {m["message"]["source"]: m["message"]["values"] for m in e["updates"][k]}
        if state == "ordered":
            past.extend(bits)
        key = json.dumps([bits, names, current["reason"], past], sort_keys=True)
        a, b = assigned[k], effects[k]
        if not (a["attempt"] == b["attempt"] == p["attempt"]):
            raise ValueError("unmatched")
        label = 0 if b["units"][p["accounts"].index(a["chain"][0])] else next(
            j for j in range(1, 6) if b["rows"][j-1])
        outcomes[key][label] += 1
        t = e["updates"][k][-1]["received"]
        deadline = min(b["opened"]+250000000, b["committing" if state=="commit" else "finish"])
        credits[key][label] += int(state not in ("due","commit") or b["start"] < t < deadline)
    return list(outcomes.values()), [credits[u] for u in outcomes]


def solve(rows, credits, target, routine=False):
    # A binary variable selects a label for one key. No selection retains all labels.
    total = sum(rows, Counter())
    variables = [(i, label) for i, row in enumerate(rows) for label in row]
    votes = lil_matrix((len(rows)+12, len(variables)), dtype=int)
    gain = []
    for c, (i, label) in enumerate(variables):
        votes[i, c] = 1
        for q, n in rows[i].items():
            if q != label:
                votes[len(rows)+q, c] = n
            else:
                votes[len(rows)+6+q, c] = -credits[i][q]
                gain.append(credits[i][q] if not routine or label == 0 else 0)
    upper = [1]*len(rows) + [total[q]//20 for q in range(6)] + [
        -((4*total[q]+4)//5) if target else 0 for q in range(6)]
    model = votes.tocsr()
    res = milp(-np.array(gain), integrality=1, bounds=Bounds(0,1),
               constraints=LinearConstraint(model, -np.inf, upper),
               options={"mip_rel_gap":0.0})
    if res.status == 2 and target:
        return None
    if not res.success or res.mip_gap > 1e-10:
        raise RuntimeError(res.message)
    integers = np.rint(res.x).astype(int)
    if not ((integers >= 0).all() and (integers <= 1).all() and (model @ integers <= upper).all()
            and int(integers @ gain) == round(-res.fun)):
        raise ValueError("infeasible integer witness")
    return int(integers @ gain)


def main():
    report = json.loads((HOME / "limits68.json").read_bytes())
    for name, slices in report.items():
        for state, stats in slices.items():
            rows, credits = groups(name, state)
            maximum = solve(rows, credits, False)
            if (maximum != stats["capped"] or len(rows) != stats["groups"]
                    or solve(rows, credits, False, routine=True) != stats["max_routine"]
                    or sum(max(row.values()) for row in credits) != stats["majority"]):
                raise ValueError("independent recount disagrees")
            both = solve(rows, credits, True)
            if both is not None or not stats["max_routine"] < stats["minimum_routine"]:
                raise ValueError("joint attainability result changed")
            print(name, state, maximum, stats["max_routine"], "joint feasible without timing", both is not None)


if __name__ == "__main__":
    main()
