"""379B. Exhaustive integer oracle. No records, fitted parameters or timers."""
from collections import Counter
from functools import lru_cache
from itertools import combinations, product
import json
from pathlib import Path
from random import Random
import sys


LAB = Path(__file__).resolve().parents[2] / "experiments" / "article2-attack-state-lab-v02"
SEED = 0x8B62D364B804039B
DOMAIN = (-6, 6, 5, 2, 3)
FIXED = ((-6, -5), (-4, -2), (-1, 1), (2, 4), (5, 6))


def examples():
    rng = Random(SEED)
    for k in (4, 8):
        for _ in range(128):
            lines = tuple((rng.randint(-5, 5), rng.randint(-16, 16)) for _ in range(k))
            types = [1, 2] * (k // 2)
            rng.shuffle(types)
            yield lines, tuple(types)


@lru_cache(maxsize=None)
def partitions(lo, hi, count, minimum, maximum):
    """All possible cuts between adjacent integers, then filter by width."""
    valid = []
    for cuts in combinations(range(lo + 1, hi + 1), count - 1):
        starts = (lo, *cuts)
        ends = tuple(x - 1 for x in cuts) + (hi,)
        cells = tuple(zip(starts, ends, strict=True))
        if all(minimum <= b - a + 1 <= maximum for a, b in cells):
            valid.append(cells)
    if not valid:
        raise ValueError("infeasible grid")
    return tuple(valid)


def trace(lines, lo, hi):
    actual = {}
    for value in range(lo, hi + 1):
        scores = [a * value + b for a, b in lines]
        actual[value] = scores.index(max(scores))
    return actual


def possible(actual, cell, padding):
    # Enumerate original inputs instead of inverting the pairwise inequalities.
    left, right = cell
    return {winner for z, winner in actual.items() if left - padding <= z <= right + padding}


def objective(actual, cells, error):
    # Each sensor reading counts once, irrespective of how many z could cause it.
    return sum(b - a + 1 for a, b in cells if len(possible(actual, (a, b), error)) == 1)


def optima(actual, domain, error):
    grids = partitions(*domain)
    results = [(objective(actual, cells, error), cells) for cells in grids]
    best = max(v for v, _ in results)
    ties = [cells for value, cells in results if value == best]
    return best, min(ties, key=lambda cells: tuple(b - a + 1 for a, b in cells)), len(ties)


def check(partition, lines, domain, error):
    actual = trace(lines, *domain[:2])
    best, expected, ties = optima(actual, domain, error)
    result = partition(lines, *domain, error)
    if (type(result) is not tuple or result != expected or
            any(type(x) is not int for cell in result for x in cell)):
        raise AssertionError((lines, domain, error, expected, result))
    return actual, expected, best, ties


def evaluate(actual, cells, types, noise, padding):
    """Count every ordered pair (input, measured value) in the allowed band."""
    reachable = tuple(dict.fromkeys(actual.values()))
    alt = {winner: i % 2 for i, winner in enumerate(reachable)}
    by_measurement = {}
    for cell in cells:
        indices = possible(actual, cell, padding)
        for m in range(cell[0], cell[1] + 1):
            by_measurement[m] = indices
    result = Counter()
    masses = Counter()
    for z, winner in actual.items():
        for m in actual:
            if abs(z - m) > noise:
                continue
            indices = by_measurement[m]
            kinds = {types[i] for i in indices}
            alternate = {alt[i] for i in indices}
            result.update(pairs=1, row=int(indices == {winner}), row_excluded=int(winner not in indices),
                          kind=int(kinds == {types[winner]}), kind_excluded=int(types[winner] not in kinds),
                          ambiguous_kind=int(len(kinds) > 1),
                          alternating=int(alternate == {alt[winner]}))
            masses[frozenset(indices | {winner})] += 1
    if padding == noise:
        # Try all binary assignments to reachable rows, without a balance constraint.
        worst = min(sum(n for group, n in masses.items() if len({labels[i] for i in group}) == 1)
                    for bits in product((1, 2), repeat=len(reachable))
                    for labels in [dict(zip(reachable, bits, strict=True))])
        if (result["row_excluded"] or result["kind_excluded"] or
                not worst == result["row"] == result["alternating"]):
            raise AssertionError((actual, cells, result, worst))
        result["worst"] = worst
    return result


def controls(partition):
    # Include coincident lines, ties exactly at an integer, and translated grids.
    cases = (
        (((1, 0), (1, 0), (1, -1)), (-4, 3, 4, 1, 3)),
        (((2, -4), (0, 0), (-1, 2)), (0, 8, 3, 2, 4)),
        (((0, 4), (1, -3), (2, -12)), (4, 11, 4, 2, 2)),
        (((-3, 1), (2, 1), (0, 1), (0, 3)), (-3, 4, 3, 2, 4)),
    )
    for lines, domain in cases:
        for error in (0, 1):
            check(partition, lines, domain, error)
    return 2 * len(cases)


def verify(partition):
    totals = {"0": Counter(), "1": Counter()}
    for lines, types in examples():
        for error in (0, 1):
            actual, chosen, best, ties = check(partition, lines, DOMAIN, error)
            row = totals[str(error)]
            reference = objective(actual, FIXED, error)
            row.update(cases=1, grids=len(partitions(*DOMAIN)), opt_ties=int(ties > 1),
                       objective=best, fixed_objective=reference, gains=int(best > reference))
            for name, grid in (("chosen", chosen), ("fixed", FIXED)):
                counts = evaluate(actual, grid, types, error, error)
                row.update({name + "_" + key: v for key, v in counts.items()})
            if error:
                naive = optima(actual, DOMAIN, 0)[1]
                counts = evaluate(actual, naive, types, 1, 0)
                row.update({"naive_" + key: v for key, v in counts.items()})
    return dict(control_checks=controls(partition), random_cases=totals)


if __name__ == "__main__":
    sys.path.insert(0, str(LAB))
    from workflow_phase_review.task_choice_cells import partition
    print(json.dumps(verify(partition), sort_keys=True))
