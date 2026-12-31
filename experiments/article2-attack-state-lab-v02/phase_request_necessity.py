"""Did unapproved queue edits affect the next selection? Diagnostic only.

The application owns an immutable snapshot of the entire edit log, with a
fresh local identity for each choice. A trusted adapter supplies decisions
for individual edits. No assumption about motive or phase is made here.
"""
from dataclasses import dataclass
from typing import NamedTuple

SAME = 1
CHANGED = 2
BOTH = SAME | CHANGED


class Edit(NamedTuple):
    serial: int
    card: int
    delta: int


@dataclass(frozen=True, slots=True, eq=False)
class Choice:
    base: tuple[int, ...]
    edits: tuple[Edit, ...]

    def __post_init__(self):
        if (type(self.base) is not tuple or not self.base or
                any(type(x) is not int for x in self.base) or type(self.edits) is not tuple):
            raise ValueError("invalid priorities or log")
        for i, e in enumerate(self.edits):
            if (type(e) is not Edit or type(e.serial) is not int or e.serial != i
                    or type(e.delta) is not int or type(e.card) is not int
                    or not 0 <= e.card < len(self.base)):
                raise ValueError("invalid edit or discontinuous serial")


class Decisions(NamedTuple):
    choice: Choice
    entries: tuple[tuple[Edit, bool], ...]


def approvals(c, d):
    """Align received decisions. None for an invalid batch, None cells for losses."""
    if (type(c) is not Choice or type(d) is not Decisions or
            d.choice is not c or type(d.entries) is not tuple):
        return None
    known = [None] * len(c.edits)
    for row in d.entries:
        if type(row) is not tuple or len(row) != 2 or type(row[1]) is not bool:
            return None
        e, permit = row
        if (type(e) is not Edit or type(e.serial) is not int or type(e.card) is not int
                or type(e.delta) is not int or not 0 <= e.serial < len(known)
                or e != c.edits[e.serial] or known[e.serial] is not None):
            return None
        known[e.serial] = permit
    return known


def estimate(c, d, *, complete_only=False, missing_denied=False):
    """Compare actual winner with all winners consistent with the approvals.

    A smaller index wins ties. Each missing edit decision independently
    affects just one priority. All favourable endpoints for one card and
    adverse endpoints for its competitors can therefore hold together.
    The two keyword options are comparison policies, never defaults.
    """
    known = approvals(c, d)
    if known is None or (complete_only and None in known):
        return BOTH
    actual = list(c.base)
    low = actual.copy()
    high = actual.copy()
    for (_, i, delta), ok in zip(c.edits, known):
        actual[i] += delta
        if ok:
            low[i] += delta
            high[i] += delta
        elif ok is None and not missing_denied:
            if delta < 0:
                low[i] += delta
            else:
                high[i] += delta
    winner = actual.index(max(actual))
    same, changed = SAME, 0
    for i, minimum in enumerate(low):
        if i == winner:
            continue
        if minimum > high[winner] or (minimum == high[winner] and i < winner):
            same = 0
        if high[i] > low[winner] or (high[i] == low[winner] and i < winner):
            changed = CHANGED
    return same | changed
