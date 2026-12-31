"""Direct execution reference for PLAN378; no logs, timing or evaluator training."""
from collections import defaultdict
from functools import cache
from hashlib import sha256
from itertools import combinations, combinations_with_replacement, product
import json
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_review.task_choice_path import feasible

DOMAIN = range(-6, 7)
BINARY = (None,) * 4
ANCHORS = ((-5, 0, 5), (-4, -1, 3), (-5, -2, 4), (-3, 1, 6))
WINDOWS = tuple(combinations_with_replacement((1, 2, 3), 2))


def response(anchors, z):
    if anchors is None:
        return int(z > 0)  # -z vs z, first wins a tie
    distances = [abs(z - p) for p in anchors]
    return distances.index(min(distances))


@cache
def executions(questions, windows, domain):
    """Enumerate all boundaries, all tuples of values, then retain possible traces."""
    traces = defaultdict(set)
    for cuts in combinations(range(1, len(questions)), len(windows)):
        if not all(l <= c <= r for (l, r), c in zip(windows, cuts, strict=True)):
            continue
        editions = [sum(c <= t for c in cuts) for t in range(len(questions))]
        for params in product(domain, repeat=len(windows) + 1):
            answers = tuple(response(q, params[e]) for q, e in zip(questions, editions, strict=True))
            traces[answers].add(params[-1])
    return traces


def encode(question, answer):
    if answer is None:
        return None
    # max(2*p*z-p^2) = z^2 - min((z-p)^2). Only used for calling the code under test.
    lines = ((-1, 0), (1, 0)) if question is None else tuple((2*p, -p*p) for p in question)
    return lines, answer


@cache
def reference(questions, answers, windows, domain=DOMAIN):
    actual = set()
    for trace, values in executions(questions, windows, domain).items():
        if all(y is None or x == y for x, y in zip(trace, answers, strict=True)):
            actual.update(values)
    history = tuple(encode(q, a) for q, a in zip(questions, answers, strict=True))
    intervals = feasible(history, windows, domain[0], domain[-1])
    covered = set()
    if type(intervals) is not tuple or len(intervals) > 1:
        raise AssertionError(("interval type", intervals))
    for interval in intervals:
        if (type(interval) is not tuple or len(interval) != 2 or
                any(type(x) is not int or x not in domain for x in interval) or
                interval[0] > interval[1]):
            raise AssertionError(("interval", interval))
        covered.update(range(interval[0], interval[1]+1))
    if actual != covered:
        raise AssertionError((history, windows, domain, sorted(actual), intervals))
    return frozenset(actual)


def add(table, name, predicted, truth):
    row = table.setdefault(name, dict(n=0, exact=0, excluded=0))
    row["n"] += 1
    row["exact"] += int(predicted == {truth})
    row["excluded"] += int(truth not in predicted)


def bases377():
    """Check the sealed plan via its specified RNG, retain one item per base."""
    rng = Random(377394)
    full, bases = [], []
    for implementation in ("scan", "sort"):
        for i in range(96):
            lines = tuple((rng.randint(-5, 5), rng.randint(-16, 16)) for _ in range(4))
            pairs = [(72, 19), (72, 57), (72, 35), (72, 63)]
            rng.shuffle(pairs)
            z = rng.randint(-6, 6)
            centre = round(z / 3) * 3
            bases.append((lines, tuple(pairs), z))
            for role, result, pause in product((0, 1), ("retain", "replace", "cancel"), (0, 3)):
                full.append((implementation, i, lines, tuple(pairs), z, centre, role,
                             result, pause, bool(rng.randrange(2))))
    rng.shuffle(full)
    digest = sha256(json.dumps(full, separators=(",", ":")).encode()).hexdigest()
    if digest != "8856bda1a2e6827908fbd35e284f411dc553a5a131087c4e6f92950c1b5d509f":
        raise AssertionError("Wrong 377 plan")
    return bases


def mechanism(lines, pairs, v):
    scores = [a*v + b for a, b in lines]
    index = scores.index(max(scores))
    return 2 if pairs[index][1] in (35, 63) else 1


def next_choice():
    out = {}
    empty = 0
    for lines, pairs, z in bases377():
        history = tuple(response(q, v) for q, v in zip(ANCHORS, (-z, -z, z, z), strict=True))
        uncertain = reference(ANCHORS, history, ((1, 3),))
        known = reference(ANCHORS, history, ((2, 2),))
        lost = reference(ANCHORS, history[:3] + (None,), ((1, 3),))
        for changed in (False, True):
            v = -z if changed else z
            cell = {u for u in DOMAIN if round(u / 3) == round(v / 3)}
            truth = mechanism(lines, pairs, v)
            if changed:
                old = uncertain & cell
                empty += int(not old)
                methods = {"silent": old or cell, "new_edition": cell}
            else:
                methods = {"cell377": cell, "window": uncertain & cell,
                           "known": known & cell, "missing4": lost & cell}
            for name, possible in methods.items():
                guesses = {mechanism(lines, pairs, u) for u in possible}
                add(out, name, guesses, truth)
    return out, empty


def binary_grid():
    out, roles = {}, {}
    incompatible = 0
    for answers in product((0, 1), repeat=4):
        single = not reference(BINARY, answers, ())
        separate = any(not reference((None,), (label,), ()) for label in answers)
        changes = sum(a != b for a, b in zip(answers, answers[1:]))
        for l, h in WINDOWS:
            w = ((l, h),)
            mismatch = not reference(BINARY, answers, w)
            incompatible += int(mismatch)
            guesses = {
                "window": mismatch, "constant": single, "independent": separate,
                "one_reset_anywhere": changes > 1, "first": not reference(BINARY, answers, ((l, l),)),
                "mirrored": not reference(BINARY, answers, ((4-h, 4-l),)),
                "rights_only": False, "late_no_alert": False,
            }
            for j in range(4):
                masked = answers[:j] + (None,) + answers[j+1:]
                guesses[f"missing{j+1}"] = not reference(BINARY, masked, w)
            for name, predicted in guesses.items():
                add(out, name, {predicted}, mismatch)
            # If no notice gives no decision at all, this differs from no alert.
            add(out, "late_abstain", {True, False}, mismatch)
            for incident in (False, True):
                add(roles, "mismatch_means_incident", {mismatch}, incident)
                add(roles, "role_unknown", {False, True}, incident)
    return out, incompatible, roles


def more_revisions():
    n = 0
    # Include overlapping windows, repeated windows and impossible boundary orders.
    for windows in product(WINDOWS, repeat=2):
        for answers in product((0, 1, None), repeat=4):
            reference(BINARY, answers, windows, range(-2, 3))
            n += 1
    for windows in (((1, 3), (2, 3)), ((1, 3),) * 3, ((1, 2), (1, 2), (1, 2))):
        for answers in product((0, 1, 2, None), repeat=4):
            reference(ANCHORS, answers, windows, range(-3, 4))
            n += 1
    return n


def main():
    flags, mismatches, roles = binary_grid()
    mechanisms, empty = next_choice()
    print(json.dumps(dict(flags=flags, mismatches=mismatches, roles=roles,
                          mechanisms=mechanisms, silent_empty=empty,
                          multi_revision_checks=more_revisions()), sort_keys=True))


if __name__ == "__main__":
    main()
