"""380B. Check the last task's possible parents by listing complete assignments."""
from collections import Counter
from itertools import product
from pathlib import Path
from random import Random
import sys

LAB = Path(__file__).resolve().parents[2] / "experiments" / "article2-attack-state-lab-v02"


def oracle(rows):
    return frozenset(choice[-1] for choice in product(*rows)
                     if len(set(choice)) == len(rows))


def matrices(tasks, parents):
    cells = tasks * parents
    masks = range(1 << cells)
    if cells == 16:
        # Both endpoints and 254 distinct interior matrices, sampled once.
        masks = [0, 65535, *Random(0x380B).sample(range(1, 65535), 254)]
    for mask in masks:
        yield tuple(frozenset(j for j in range(parents)
                              if mask & (1 << (i * parents + j)))
                    for i in range(tasks))


def main():
    sys.path.insert(0, str(LAB))
    from workflow_phase_review.task_trigger import possible_last

    totals = Counter()
    for tasks, parents in product(range(1, 5), repeat=2):
        counts = Counter()
        for rows in matrices(tasks, parents):
            expected = oracle(rows)
            actual = possible_last(rows)
            if (type(actual) is not frozenset or any(type(x) is not int for x in actual)
                    or actual != expected):
                raise AssertionError((tasks, parents, rows, expected, actual))
            counts[len(expected)] += 1
        totals.update(counts)
        print(f"{tasks}x{parents}", sum(counts.values()), dict(sorted(counts.items())))
    print("Total", sum(totals.values()), "by number of parents", dict(sorted(totals.items())))


if __name__ == "__main__":
    main()
