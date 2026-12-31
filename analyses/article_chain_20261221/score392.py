"""Reconcile after commitment. Unavailable and ambiguous remain in denominator."""
from collections import Counter, defaultdict
from statistics import median

from capture392 import OPERATIONS, DEADLINE, check, recipes


def tally(v, answer, expected, ontime):
    v[0] += 1
    v[1] += answer == expected
    v[2] += answer is not None and not (answer & expected)
    v[3] += answer is not None and answer.bit_count() > 1
    v[4] += answer is None
    v[5] += ontime and answer == expected
    v[6] += ontime


def score(rows, count, waits):
    counts = defaultdict(lambda: [0]*7)
    delays = defaultdict(list)
    status = defaultdict(Counter)
    paired = defaultdict(lambda: [0]*4)
    for row, recipe in zip(rows, recipes(count, waits), strict=True):
        key, ctrl, methods, arms, receipt = row
        expected, plan, ref_order = recipe
        check(key == expected and ref_order == arms and set(methods) == set(arms)-{"control"})
        delayed, _, op, n, mode = key
        _, ij, jk, order, labels, *_ = plan
        check(len(receipt) == len(ctrl) == n and min(ctrl) > 0)
        check(sorted(range(n), key=ctrl.__getitem__) == list(order))
        section = "wait" if delayed else mode
        for arm, (start, done, end, sent, code, result) in methods.items():
            check(0 < start <= done <= end and len(sent) == n)
            check(sorted(range(n), key=sent.__getitem__) == list(order))
            check((result is not None) == (code == "ok"))
            status[section+"."+arm][code] += 1
            delays[section+"."+arm].append((start, done-start, end-done, end, min(ctrl), min(sent)))
        for j, (i, attempt, dest, kind, value) in enumerate(receipt):
            check(j == attempt == ij[i] and dest == jk[j] and kind == op)
            check(value == {"list":"1", "reserve":"7"}.get(op, "sample"))
            phase = OPERATIONS.index(kind)+1 if labels[i] else 0
            wanted = (1 << (i*n+dest), 1 << phase, 1 << phase)
            hits = {}
            for arm, (_, _, end, sent, code, result) in methods.items():
                timely = result is not None and end < min(DEADLINE, ctrl[j], sent[j])
                group = section+"."+arm+"."
                for index, target in enumerate(("pair", "known", "blind")):
                    a = result[index][j] if result is not None else None
                    for part in ("all", "q"+str(phase)):
                        tally(counts[group+target+"."+part], a, wanted[index], timely)
                exact = result is not None and result[0][j] == wanted[0]
                hits[arm] = (exact, exact and timely)
            if not delayed:
                for other in ("local","separate"):
                    t = paired[section+"."+other]
                    for s in (0,1):
                        a, b = hits["joint"][s], hits[other][s]
                        t[2*s] += a and not b
                        t[2*s+1] += b and not a
    return dict(columns=["n", "correct", "excluded", "multiple", "unavailable",
                         "strict_correct", "on_time"], rows=dict(counts),
                statuses=dict(status), paired_names=["only_joint", "only_baseline",
                                                     "only_joint_strict", "only_baseline_strict"],
                paired=dict(paired), median_columns=["prepare", "send_and_compute",
                               "delivery", "received", "first_control", "first_actual"],
                medians_ns={k:list(map(median, zip(*v))) for k,v in delays.items()})
