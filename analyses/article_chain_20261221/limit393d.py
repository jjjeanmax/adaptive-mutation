"""Post hoc finite-sample upper bounds from disjoint TP/BP pairs in 393D.

Each pair has the same observed signature. A deterministic signature-only
decision may abstain. We even allow it to choose actions independently for
different pairs in the same group, so the resulting bound is optimistic.
No row data, training or individual predictions are required here.
"""
import json
from pathlib import Path
from itertools import product

DIR = Path(__file__).resolve().parent


def bounds(target, opposite, pairs):
    if min(target, opposite) <= 0 or not 0 <= pairs <= min(target, opposite):
        raise ValueError("invalid counts")
    budget = opposite // 20
    needed = (4 * target + 4) // 5
    upper = target - max(0, pairs - budget)
    return dict(n=target, allowed_wrong_in_opposite=budget, required_right=needed,
                max_right=upper, max_fraction=upper / target,
                min_pairs_to_separate=max(0, needed - upper),
                min_pairs_zero_opposite_errors=max(0, needed - (target - pairs)))


def self_test():
    # Exhaustively optimize in the relaxed problem on small sets of pairs.
    # Actions 1, 0, -1 mean target, abstention and opposite.
    for pairs in range(7):
        for other in (7, 19, 20, 21, 39, 40, 100, 160):
            for n in (7, 10, 11, 19, 25, 30):
                b = bounds(n, other, pairs)
                def best(m):
                    return max(n - m + a.count(1) for a in product((-1, 0, 1), repeat=m)
                               if 20 * a.count(1) <= other)
                first = next(k for k in range(pairs + 1)
                             if 5 * best(pairs - k) >= 4 * n)
                if (b["max_right"], b["min_pairs_to_separate"]) != (best(pairs), first):
                    raise AssertionError((pairs, n, other))
    print("336 relaxed instances verified")


def analyze(s):
    if s["classes"][:2] != ["TruePositive", "BenignPositive"]:
        raise ValueError("unexpected label order")
    h = s["held"]
    if s["held_no_ties"]["n"] != h["n"] or h["contradictory"] or h["no_unique_grade"]:
        raise ValueError("ambiguous sample")
    out = {}
    for key, row in s["ambiguity"].items():
        if row["counts"] != h["grades"][:2]:
            raise ValueError("incomplete coverage")
        t, b = row["counts"]
        m = row["disjoint_pairs"]
        out[key] = dict(pairs=m, TP=bounds(t, b, m), BP=bounds(b, t, m))
    return out


if __name__ == "__main__":
    self_test()
    result = analyze(json.loads((DIR / "results393d.json").read_text("utf8")))
    for name, row in result.items():
        print(name, row["pairs"], *[(row[k]["max_right"], row[k]["min_pairs_to_separate"])
                                    for k in ("TP", "BP")])
    data = json.dumps(result, indent=2, sort_keys=True) + "\n"
    dest = DIR / "limit393d.json"
    if dest.exists():
        if dest.read_text("utf8") != data:
            raise ValueError("published bounds differ")
    else:
        with dest.open("x", encoding="utf8", newline="\n") as f:
            f.write(data)
