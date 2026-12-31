"""Reconstruct all non-timing aggregates from a Boolean model, without the observer."""
from collections import Counter
import json
from itertools import product
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent


def require(condition, what):
    if not condition:
        raise ValueError(what)


def draws(blocks):
    # Reconstruct the one random choice that affects ground truth in each task.
    # No SQLite query, context variables, or production selection code is used.
    rng = Random(3891231)
    for _block, shape, choice, revision, work in product(
            range(blocks), range(5), range(4), range(3), (0, 4096)):
        layout = [0, 1, 2]
        rng.shuffle(layout)
        rng.sample([i for i in layout if i or shape != 3], 2)
        rng.sample(range(100, 100000), 8)
        answer = rng.randrange(2)
        for flip in range(2):
            rng.sample(range(3), 3)
            if revision == 0:
                yield work, bool(choice & 1), bool(choice & 2), flip, answer


def theoretical(row, sample):
    changed = row["change"] in ("route", "both")
    added = row["change"] in ("map", "both")
    time = row["moment"]
    flexible = row["route"] == "switch"
    append = row["ledger"] == "append"
    at_end = int(changed and (time == "prior" or flexible))
    filled = bool(added and (time == "prior" or append))
    now_route = at_end if time != "late" else 0
    now_map = filled if time != "late" else False
    mismatch = at_end != changed
    c = Counter()
    for work, crossed, partial, flip, answer in sample:
        if work != row["work"]:
            continue

        def exists(column, switched, populated):
            if populated:
                return True
            if row["layout"] == "equal":
                return bool(flip)
            other = switched ^ (crossed and column)
            return bool(flip ^ other ^ (partial and column == 0))

        actual = exists(answer, at_end, filled)
        choices = {(now_route, now_map)}
        if row["method"] == "reachable":
            choices = set(product((0, 1) if flexible else (now_route,),
                                  (False, True) if append and not now_map else (now_map,)))
        options = {exists(j, r, m) for j in (0, 1) for r, m in choices}
        if row["method"] == "fixed" and (flexible or append):
            options = {False, True}
        result = "unknown" if len(options) > 1 else "right" if actual in options else "wrong"
        c["n"] += 1
        c["added"] += int(not actual)
        c[result] += 1
        if not actual:
            c["added_" + result] += 1
        c["vote_check"] += int(options == {True})
        c["vote_expand"] += int(options == {False})
        c["wrong_owner"] += int(mismatch)
        c["right_wrong_owner"] += int(mismatch and result == "right")
    return c


def verify():
    seal = json.loads((HERE / "seal390.json").read_text())
    data = json.loads((HERE / "results390.json").read_text())
    require(seal == data["seal"] and seal["rows"] == 25600 and seal["blocks"] == 4, "seal")
    sample = list(draws(seal["blocks"]))
    keys = set(product(("equal", "opposite"), ("switch", "bound"), ("append", "bound"),
                       [("stable", "none")] + list(product(("prior", "queued", "late"),
                                                        ("route", "map", "both"))),
                       (0, 4096), ("instant", "fixed", "reachable")))
    totals = {m:Counter() for m in ("instant", "fixed", "reachable")}
    for row in data["rows"]:
        key = (row["layout"], row["route"], row["ledger"], (row["moment"], row["change"]),
               row["work"], row["method"])
        keys.remove(key)
        expected = theoretical(row, sample)
        for name in ("n", "added", "right", "wrong", "unknown", "wrong_owner",
                     "right_wrong_owner", "vote_check", "vote_expand", "added_right",
                     "added_wrong", "added_unknown"):
            require(row.get(name, 0) == expected[name], (key, name))
        c = Counter({k:v for k, v in row.items() if isinstance(v, int)})
        require(0 <= c["strict"] <= c["right"] and
                c["strict"] <= c["control_later"] <= c["n"] and
                0 <= c["added_strict"] <= c["added_right"] and
                0 <= c["strict"] - c["added_strict"] <= c["right"] - c["added_right"] and
                0 <= c["strict_wrong_owner"] <= min(c["right_wrong_owner"], c["strict"]) and
                c["strict"] - c["strict_wrong_owner"] <= c["right"] - c["right_wrong_owner"],
                ("timing bounds", key))
        totals[row["method"]].update(c)
    require(not keys, "missing cells")
    fields = ("n", "right", "strict", "wrong", "unknown", "wrong_owner", "strict_wrong_owner")
    print("verified 480 groups and timing bounds", *fields)
    for method, counts in totals.items():
        require(counts["n"] == seal["rows"], "total")
        print(method, *(counts[k] for k in fields))


if __name__ == "__main__":
    verify()
