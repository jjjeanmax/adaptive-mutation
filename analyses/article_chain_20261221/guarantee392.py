"""Post-hoc decision-tree bounds for the truthful designs of 392D.

Only independent reconstruction helpers are used. No outputs, individual
clocks or recorded responses are needed. Costs ignore execution time.
"""
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify392d import recipes, require, schedules


def limits(assignments, roles):
    """Minimum worst-case number of queries and best one-query guarantee."""
    n = len(roles)
    paths = sorted(set(assignments))
    require(paths and all(sorted(p) == list(range(n)) for p in paths), "mapping")
    labels = [tuple(roles[i] for i in p) for p in paths]
    inverse = [tuple(p.index(i) for i in range(n)) for p in paths]

    def splits(indices):
        for i in range(n):
            by_attempt = defaultdict(list)
            for x in indices:
                by_attempt[inverse[x][i]].append(x)
            if len(by_attempt) > 1:
                yield tuple(tuple(branch) for branch in by_attempt.values())

    def known(indices):
        return sum(len({labels[x][j] for x in indices}) == 1 for j in range(n))

    @lru_cache(maxsize=None)
    def depth(indices):
        if known(indices) == n:
            return 0
        return 1 + min(max(depth(branch) for branch in parts) for parts in splits(indices))

    root = tuple(range(len(paths)))
    before = known(root)
    once = max((min(known(branch) for branch in parts) for parts in splits(root)),
               default=before)
    needed = depth(root)
    require((needed <= 1) == (once == n) and (needed == 0) == (before == n)
            and before <= once and needed < n, "inconsistent decision tree")
    depth.cache_clear()
    return needed, before, once


def audit():
    # Two independent swaps, one task of each role in each pair.
    sample = [(a, 1-a, b, 5-b) for a in (0, 1) for b in (2, 3)]
    require(limits(sample, (0, 1, 0, 1)) == (2, 0, 2), "independent ambiguity")
    require(limits(sample, (1, 1, 0, 0)) == (0, 4, 4), "irrelevant ambiguity")
    require(limits(sample, (1, 1, 0, 1)) == (1, 2, 4), "single ambiguity")
    rows = defaultdict(Counter)
    for key, plan, _ in recipes(12):
        delayed, _, _, n, mode = key
        if mode == "swapped":
            continue  # truthful-record premise explicitly violated
        paths = {tuple(i for i, _ in s) for s in schedules(plan, mode)}
        needed, before, once = limits(paths, plan[4])
        row = rows[("5ms" if delayed else "immediate") + "." + mode]
        row.update(groups=1, attempts=n, initial=before, guaranteed_once=once,
                   questions_worst_case=needed)
        row["depth_" + str(needed)] += 1
    require(len(rows) == 6 and all(r["groups"] == 180 and r["attempts"] == 780
                                   for r in rows.values()), "incomplete design")
    return dict(rows)


if __name__ == "__main__":
    print(json.dumps(audit(), sort_keys=True, indent=2))
