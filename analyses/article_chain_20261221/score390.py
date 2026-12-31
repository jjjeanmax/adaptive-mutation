"""Audit effects against generating states and score each matched execution."""
from collections import Counter, defaultdict
from statistics import median

from capture389 import scenarios, check

METHODS = ("instant", "fixed", "reachable")


def expected(key, case):
    layout, route, ledger, moment, change, work = key
    base, _, entries, replies, answer, first, second, _ = case
    check(base[4] == work and base[3] == "stable")
    initial = (second if base[2] & 1 and answer else first)
    alternate = second if initial == first else first
    changed = change in ("route", "both")
    parent = alternate if changed else initial
    child = parent if route == "switch" or moment == "prior" else initial
    known = bool(base[5]) if layout == "equal" else replies[answer] in entries[child][2]
    filled = change in ("map", "both") and (ledger == "append" or moment == "prior")
    old, new = (1, 2) if known or filled else (None, 1)
    return (child, replies[answer], old, new), parent


def score(rows, n):
    source = {case[0]:case for case in scenarios(n) if case[0][3] == "stable"}
    counts = defaultdict(Counter)
    remaining = defaultdict(list)
    unique = set()
    for (key, base), measured, order, receiver in rows:
        check((key, base) not in unique and sorted(order) == [0, 1, 2, 3])
        unique.add((key, base))
        check(expected(key, source[base]) == receiver)
        (actual, _, before, _), target = receiver
        truth = 2 if before is None else 1
        _, _, _, reg_limit, worker_limit = measured[0]
        for name, (vote, reg, worker, own_reg, own_worker) in zip(METHODS, measured[1:], strict=True):
            check(vote in (1, 2, 3))
            cell = key + (name,)
            c = counts[cell]
            c["n"] += 1
            c["wrong_owner"] += int(actual != target)
            c["added"] += int(truth == 2)
            result = "right" if vote == truth else "unknown" if vote == 3 else "wrong"
            c[result] += 1
            margin = min(reg_limit - reg, worker_limit - worker, own_reg - reg, own_worker - worker,
                         250_000_000 - reg, 250_000_000 - worker)
            remaining[cell].append(margin)
            c["strict"] += int(margin > 0 and result == "right")
            if truth == 2:
                c["added_" + result] += 1
                c["added_strict"] += int(margin > 0 and result == "right")
            c["right_wrong_owner"] += int(result == "right" and actual != target)
            c["strict_wrong_owner"] += int(margin > 0 and result == "right" and actual != target)
            c["vote_check"] += int(vote == 1)
            c["vote_expand"] += int(vote == 2)
            c["control_later"] += int(reg < reg_limit and worker < worker_limit)
    check(len(counts) == 480 and len(unique) == n * 6400)
    out = []
    for key, c in sorted(counts.items()):
        check(c["n"] == n*40 == c["right"] + c["wrong"] + c["unknown"])
        check(c["vote_check"] + c["vote_expand"] == c["right"] + c["wrong"])
        c["median_margin_ns"] = median(remaining[key])
        out.append(dict(zip(("layout", "route", "ledger", "moment", "change", "work", "method"),
                            key, strict=True), **c))
    return dict(rows=out)
