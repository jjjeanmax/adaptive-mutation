"""Direct integer enumerations for 377. No event inputs, labels or timings."""
from itertools import combinations_with_replacement, product
import json
from pathlib import Path
import sys


LAB = Path(__file__).resolve().parents[2] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_review.task_selection import independent, winners


def oracle(lines, lo, hi):
    # The common-input histories are the diagonal of the full product.
    shared, separate = {}, {}
    trials = ties = diagonal = diagonal_ties = 0
    for zs in product(range(lo, hi + 1), repeat=len(lines)):
        values = [a * z + b for (a, b), z in zip(lines, zs, strict=True)]
        top = max(values)
        selected = values.index(top)  # smallest index, including repeated lines
        tie = values.count(top) > 1
        separate.setdefault(selected, zs)
        trials += 1
        ties += int(tie)
        if all(z == zs[0] for z in zs):
            shared.setdefault(selected, zs)
            diagonal += 1
            diagonal_ties += int(tie)
    return shared, separate, (diagonal, trials, diagonal_ties, ties)


def verify(lines, lo, hi):
    shared, separate, counts = oracle(lines, lo, hi)
    for method, truth in ((winners, shared), (independent, separate)):
        result = method(lines, lo, hi)
        expected = tuple(sorted(truth))
        if (type(result) is not tuple or any(type(i) is not int for i in result)
                or result != expected):
            raise AssertionError((method.__name__, lines, lo, hi, expected, result))
    if not shared or not shared.keys() <= separate.keys():
        raise AssertionError(("diagonal", lines, lo, hi))
    return shared, separate, counts


def grid(arity):
    pairs = tuple(product((-1, 0, 1), repeat=2))
    bounds = tuple(combinations_with_replacement(range(-2, 3), 2))
    stats = dict(cases=0, shared_trials=0, independent_trials=0, shared_ties=0,
                 independent_ties=0, shared_unique=0, independent_unique=0,
                 narrower=0, gained_unique=0, example=None)
    for lines in product(pairs, repeat=arity):
        for lo, hi in bounds:
            common, free, counts = verify(lines, lo, hi)
            stats["cases"] += 1
            for key, number in zip(("shared_trials", "independent_trials", "shared_ties",
                                   "independent_ties"), counts, strict=True):
                stats[key] += number
            stats["shared_unique"] += int(len(common) == 1)
            stats["independent_unique"] += int(len(free) == 1)
            stats["narrower"] += int(len(common) < len(free))
            if len(common) == 1 and len(free) > 1:
                stats["gained_unique"] += 1
                if (stats["example"] is None and len(set(lines)) == arity
                        and (arity == 2 or len({a for a, _ in lines}) > 1) and lo < 0 < hi):
                    i = min(free.keys() - common.keys())
                    stats["example"] = dict(lines=lines, lo=lo, hi=hi, shared=sorted(common),
                                            independent=sorted(free), extra_winner=i,
                                            independent_inputs=free[i])
    if not (stats["cases"] == len(pairs) ** arity * len(bounds) and
            stats["shared_unique"] - stats["independent_unique"] == stats["gained_unique"]):
        raise AssertionError(("grid", arity))
    if stats["example"] is None:
        raise AssertionError(("missing witness", arity))
    return stats


def exhaustive():
    out = {"two": grid(2), "three": grid(3)}
    # Larger arities use selected edge cases only, outside the two full grids.
    examples = 0
    for n in (4, 5, 6):
        lines = ((1, 0), (-1, 0), (0, 1), (1, 0), (0, -1), (-1, 1))[:n]
        for group in (lines, lines[::-1], ((1, -1),) * n):
            for interval in ((-1, 1), (-2, -2), (0, 1)):
                verify(group, *interval)
                examples += 1
    out["extra_cases_4_to_6"] = examples
    return out


if __name__ == "__main__":
    print(json.dumps(exhaustive(), sort_keys=True))
