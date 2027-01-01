"""Reconcile published aggregates offline. Does not recreate user-level data."""
from fractions import Fraction
import json
from math import isclose
from pathlib import Path


def load(name):
    return json.loads(Path(__file__).with_name(name + ".json").read_text("utf8"))


def check(value, context):
    if not value:
        raise ValueError(context)


def close(x, y):
    check(isclose(x, y, rel_tol=0, abs_tol=1e-12), (x, y))


def cases():
    new, old, seal = map(load, ("results435", "results430", "seal435"))
    held = new["held"]
    check(held["n"] == seal["blocks"] == 46650 and held["organizations"] == 889, "size")
    check(held["grades"] == [11300, 19293, 16057], "class totals")
    check(new["classes"] == seal["classes"] == old["classes"], "classes")
    check(new["methods"] == seal["methods"], "models")
    for name, group in new.items():
        if not isinstance(group, dict) or "scores" not in group:
            continue
        scores = group["scores"]
        check(set(scores) == set(new["methods"]), name)
        check(sum(group["grades"]) == group["n"], name)
        for method, metrics in scores.items():
            for key in (("confident", "confusion") if name == "held" else ("confident",)):
                check(list(map(sum, metrics[key])) == group["grades"], (name, method, key))
            if name in old and method in ("full", "frequency"):
                for key in ("brier3", "org_brier3", "ece_tp", "macro_f1"):
                    close(old[name]["scores"][method][key], metrics[key])
            if name == "held":
                bins = metrics["tp_calibration"]
                check(len(bins) == 10 and sum(row[0] for row in bins) == group["n"], method)
                check(sum(row[2] for row in bins) == group["grades"][0], method)
                close(sum(abs(n * (p or 0) - y) for n, p, y in bins) / group["n"],
                      metrics["ece_tp"])
        for key, diff in group["diffs"].items():
            x, y = key.split("-")
            close(scores[x]["org_brier3"] - scores[y]["org_brier3"], diff["mean"])
            check(sum(diff["won_tied_lost"]) == group["organizations"], (name, key))
    for group, n in [(held["matches"]["org_account_full"], 338),
                     (new["same_objects"]["held"], 107), (new["same_objects"]["clean"], 71)]:
        check(group["disjoint_pairs"] == n, n)
        for method, counts in group["methods"].items():
            check(sum(counts[k] for k in ("correct", "reverse", "tie")) == n, (n, method))
            check(counts["both_correct_confident"] + counts["both_wrong_confident"]
                  <= counts["both_confident"] <= n, (n, method))
        check(group["methods"]["peers"]["both_correct_confident"] == 0, n)


def references():
    data = load("results435c")["results"]
    for mode, series in data.items():
        for ref, groups in series["groups"].items():
            for key, rows in groups.items():
                for row in rows:
                    check(row[0] == sum(row[1:4]), (mode, ref, key))
            for i, row in enumerate(groups["all"]):
                totals = map(sum, zip(*(groups[f"q{q}"][i] for q in range(6)), strict=True))
                check(list(totals) == row and row[0] == 6088, (mode, ref, i))
    ref = data["full"]["groups"]
    oracle = load("conflicts435")["oracle"]
    n, m = ref["time"]["to_q1"][3][0], ref["order"]["to_q0"][3][0]
    k = oracle["shared_conflicts"]
    check(oracle["n"] == [n, m] == [21, 17] and k == 14, "overlap")
    need = [next(x for x in range(t + 1) if 5*x >= 4*t) for t in (n, m)]
    check(need == oracle["required"], "required")
    forced = [x - t + k for x, t in zip(need, (n, m))]
    check(forced == oracle["forced"] and sum(forced) > k, "incompatible")
    # Search total correct counts. Above the nonoverlap, each extra hit
    # consumes a shared position and excludes the opposite label there.
    for rule in ("with", "without"):
        best = max(min(Fraction(x, n), Fraction(y, m))
                   for x in range(n + 1) for y in range(m + 1)
                   if x + y <= n + m - k and (rule == "without" or
                       (20*(x - n + k) <= m and 20*(y - m + k) <= n)))
        check(best == Fraction(*oracle[f"best_min_{rule}_error_limit"]), rule)


if __name__ == "__main__":
    cases()
    references()
    print("435: GUIDE counts, baselines, calibration, pairs and R08B bounds reconciled")
