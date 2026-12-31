"""Rebuild 391 from the design, without calling the predictor or scorer.

The receiver digest can be reproduced. Per-run timings were not retained,
so only necessary consistency checks are possible for the timing summaries.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture391 import cases


MODES = ("full", "one_lost", "all_lost", "stale", "false_approval", "late")
RULES = ("range", "require_all", "missing_denied", "any", "winner", "base", "abstain")
ROLES = ("q0", "q1")
SAME, CHANGED, BOTH = 1, 2, 3


def require(condition, label):
    if not condition:
        raise ValueError(label)


def pick(base, edits):
    # Reverse the lower-index tie break in the sorting key, not in the scores.
    return max(range(len(base)), key=lambda i: (
        base[i] + sum(e.delta for e in edits if e.card == i), -i))


def choices(c, d, winner):
    def effect(edits):
        return SAME if pick(c.base, edits) == winner else CHANGED

    votes = dict.fromkeys(RULES, BOTH)
    votes["base"] = effect(())
    if d.choice is not c:
        return votes
    observed = dict(d.entries)
    require(len(observed) == len(d.entries) and set(observed) <= set(c.edits), "bad batch")
    approved = tuple(e for e, ok in d.entries if ok)
    missing = tuple(e for e in c.edits if e not in observed)
    answers = {
        effect(approved + tuple(e for e, keep in zip(missing, selection, strict=True) if keep))
        for selection in product((False, True), repeat=len(missing))
    }
    votes["range"] = sum(answers)
    votes["missing_denied"] = effect(approved)
    if not missing:
        votes["require_all"] = effect(approved)
    for rule in ("any", "winner"):
        relevant = {observed.get(e) for e in c.edits if rule == "any" or e.card == winner}
        if False in relevant:
            votes[rule] = CHANGED
        elif None not in relevant:
            votes[rule] = SAME
    return votes


def reconstruct():
    cells = defaultdict(Counter)
    views = defaultdict(lambda: defaultdict(Counter))
    cross = defaultdict(Counter)
    receivers = []
    seen = set()
    for key, c, d, grants, final, order in cases(48):
        block, kind, role, mode = key
        require(key not in seen and block in range(48) and mode in MODES and role in ROLES, key)
        seen.add(key)
        require(sorted(order) == sorted(("control",) + RULES), key)
        approved = tuple(e for e, ok in zip(c.edits, grants, strict=True) if ok)
        actual = pick(c.base, c.edits)
        shadow = pick(c.base, approved)
        require(actual == pick(final, ()), key)
        receivers.append((actual, shadow))
        # Include the observed attempt identity match, not its random local address.
        signature = (c.base, tuple(map(tuple, c.edits)), c is d.choice,
                     tuple((tuple(e), v) for e, v in d.entries))
        views[mode][signature][role] += 1
        change = SAME if actual == shadow else CHANGED
        label = SAME if role == "q0" else CHANGED
        for rule, vote in choices(c, d, actual).items():
            groups = [("change", "all", change), ("change", role, change), ("role", role, label)]
            if mode == "full" and rule == "range":
                groups.append(("role", kind + "_" + role, label))
            for target, subset, truth in groups:
                status = "unknown" if vote == BOTH else "hit" if vote == truth else "error"
                cells[".".join((mode, rule, target, subset))][status] += 1
            cross[mode, rule, role][vote == change, vote == label] += 1
    require(len(seen) == 5184, "incomplete design")
    ceilings = {}
    for mode, counts in views.items():
        minority = [min(v["q0"], v["q1"]) for v in counts.values()]
        total = sum(v.total() for v in counts.values())
        ceilings[mode] = dict(groups=len(counts), mixed=sum(n > 0 for n in minority),
                              ceiling=total-sum(minority), total=total)
    digest = sha256(json.dumps(receivers, separators=(",", ":")).encode()).hexdigest()
    return cells, ceilings, cross, digest


def check_time(rows, cross):
    for (mode, rule, role), counts in cross.items():
        a = rows[f"{mode}.{rule}.change.{role}"]
        b = rows[f"{mode}.{rule}.role.{role}"]
        require(a[5] == b[5], ("shared deadline", mode, rule, role))
        # The same timely runs must explain BOTH observed strict hit counts.
        # Bound how many were correct on both change and role at once.
        u, v, t = a[4], b[4], a[5]
        lower = max(0, u-counts[True, False], v-counts[False, True], u+v-t)
        upper = min(u, v, counts[True, True], counts[False, False]+u+v-t)
        require(lower <= upper, ("incompatible timed subsets", mode, rule, role))
    for mode, rule in product(MODES, RULES):
        parts = [rows[f"{mode}.{rule}.change.{role}"] for role in ROLES]
        require([sum(col) for col in zip(*parts)] == rows[f"{mode}.{rule}.change.all"],
                ("change partition", mode, rule))
    for role in ROLES:
        parts = [r for key, r in rows.items()
                 if key.startswith("full.range.role.") and key.endswith("_"+role)]
        require([sum(col) for col in zip(*parts)] == rows[f"full.range.role.{role}"],
                ("kind partition", role))


def main():
    expected, ceilings, cross, digest = reconstruct()
    data = json.loads((HERE / "results391.json").read_text(encoding="utf-8"))
    seal = json.loads((HERE / "seal391.json").read_text(encoding="utf-8"))
    require(data["seal"] == seal and seal["rows"] == 5184 and seal["blocks"] == 48, "seal")
    require(seal["receivers"] == digest, "receiver digest")
    require(data["keys"] == ["delivery", "rule", "target", "subset"], "keys")
    require(data["columns"] == ["n", "correct", "excluded", "uncertain",
                                "strict_correct", "in_time"], "columns")
    require(data["by_view"] == ceilings, "view ceilings")
    rows = data["rows"]
    require(rows.keys() == expected.keys(), "missing or extra cells")
    for key, c in expected.items():
        values = rows[key]
        require(len(values) == 6 and all(type(x) is int and x >= 0 for x in values), key)
        require(values[:4] == [c.total(), c["hit"], c["error"], c["unknown"]], key)
        n, hit, _, _, strict, timely = values
        require(strict <= min(hit, timely) and timely-strict <= n-hit, ("time bound", key))
    check_time(rows, cross)
    costs = data["compute_median_ns"]
    require(set(costs) == set(RULES), "cost keys")
    for value in (data["control_median_ns"], *costs.values()):
        require(type(value) in (float, int) and math.isfinite(value) and value > 0
                and value*2 == int(value*2), "median in ns")
    print("verified 5184 receivers, %d groups, 6 ceilings and timing bounds" % len(rows))
    print("delivery | role ceiling | range: n correct excluded uncertain strict_correct in_time")
    for mode in MODES:
        x = ceilings[mode]
        print(mode, f"{x['ceiling']}/{x['total']}", *rows[f"{mode}.range.change.all"])


if __name__ == "__main__":
    main()
