"""Passive two-recipient projection of a fixed, bounded three-field program."""
from itertools import product
from typing import NamedTuple

from phase_outputs418 import Outputs


class Delivery(NamedTuple):
    support: tuple[tuple[int, int], ...] | None
    necessary: tuple[int, int]
    possible: tuple[int, int]
    outside: int  # bit 0 permitted, bit 1 additional field
    later: int = 3  # neither later action is ruled out
    phase_mask: int = 63


UNKNOWN = Delivery(None, (0, 0), (7, 7), 3)


def _project(paths, field):
    support = tuple(sorted({(x, y | z) for x, y, z in paths}))
    low = [7, 7]
    high = [0, 0]
    outside = 0
    for pair in support:
        for i, mask in enumerate(pair):
            low[i] &= mask
            high[i] |= mask
        outside |= 2 if pair[1] & field else 1
    return Delivery(support, tuple(low), tuple(high), outside)


class Projection:
    """One local immutable generation. The owner invalidates it on reprepare.

    Accepted values describe a single shared branch. A lost flag does not
    imply that the two columns can take values from different branches.
    """
    __slots__ = ('_statement', '_generation', '_choices')

    def __init__(self, statement, generation, model, protected, *,
                 independent=False, syntax=False):
        self._statement = statement
        self._generation = generation
        self._choices = (UNKNOWN,) * 3
        if (statement is None or type(generation) is not int or generation < 0
                or type(protected) is not int or protected not in (1, 2, 4)
                or type(model) is not Outputs):
            return
        rows = model.syntax if syntax else model.exact
        if (type(rows) is not tuple or len(rows) != 2 or any(
                type(row) is not tuple or len(row) != 3 or
                any(type(v) is not int or not 0 <= v < 8 for v in row)
                for row in rows)):
            return
        hidden = product(*zip(*rows)) if independent else rows
        self._choices = (_project([rows[0]], protected),
                         _project([rows[1]], protected),
                         _project(hidden, protected))

    def observe(self, statement, generation, accepted):
        if (statement is not self._statement or type(generation) is not int
                or generation != self._generation):
            return UNKNOWN
        if accepted is None:
            return self._choices[2]
        if type(accepted) is not int or accepted not in (0, 1):
            return UNKNOWN
        return self._choices[accepted]
