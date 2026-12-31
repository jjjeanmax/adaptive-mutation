"""Only after both streams have been committed by digest."""
from collections import Counter, defaultdict
from statistics import median

from capture391 import ARMS, MODES, cases, check


def tally(counts, vote, truth, timely):
    counts[0] += 1
    counts[1] += vote == truth
    counts[2] += not (vote & truth)
    counts[3] += vote == 3
    counts[4] += timely and vote == truth
    counts[5] += timely


def score(rows, n):
    counts = defaultdict(lambda: [0]*6)
    twins = {m: defaultdict(Counter) for m in MODES}
    costs = defaultdict(list)
    controls = []
    check(len(rows) == 18 * n * len(MODES))
    for row, recipe in zip(rows, cases(n), strict=True):
        key, observed, order, (card, other) = row
        k, c, d, grants, final, ref_order = recipe
        check(key == k and ref_order == order and set(order) == set(ARMS))
        block, kind, role, mode = key
        actual = list(c.base)
        agreed = list(c.base)
        for e, ok in zip(c.edits, grants):
            actual[e.card] += e.delta
            if ok:
                agreed[e.card] += e.delta
        check(actual == list(final) and card == actual.index(max(actual)))
        check(other == agreed.index(max(agreed)))
        view = (c.base, c.edits, d.choice is c, d.entries)
        twins[mode][view][role] += 1
        effect = 1 if card == other else 2
        expected = 1 if role == "q0" else 2
        none, idle, limit = observed[0]
        check(none == idle == 0 and limit > 0)
        controls.append(limit)
        for arm, (vote, ready, sent) in zip(ARMS[1:], observed[1:], strict=True):
            check(0 < ready <= sent and vote in (1, 2, 3))
            timely = ready < min(sent, limit, 250_000_000)
            costs[arm].append(ready)
            for target, label, subset in (("change", effect, "all"),
                                          ("role", expected, role),
                                          ("change", effect, role)):
                tally(counts[(mode, arm, target, subset)], vote, label, timely)
            if arm == "range" and mode == "full":
                tally(counts[(mode, arm, "role", kind+"_"+role)], vote, expected, timely)
    ceilings = {}
    for mode, groups in twins.items():
        ceilings[mode] = dict(groups=len(groups),
                               mixed=sum(len(v) > 1 for v in groups.values()),
                               ceiling=sum(max(v.values()) for v in groups.values()),
                               total=sum(sum(v.values()) for v in groups.values()))
    return dict(columns=["n", "correct", "excluded", "uncertain", "strict_correct", "in_time"],
                keys=["delivery", "rule", "target", "subset"], by_view=ceilings,
                control_median_ns=median(controls),
                compute_median_ns={a:median(v) for a,v in costs.items()},
                rows={".".join(k): v for k,v in sorted(counts.items())})
