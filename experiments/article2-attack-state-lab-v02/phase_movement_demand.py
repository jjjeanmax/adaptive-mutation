"""Source of demand for the first lookup. Intent is not in this interface.

One trusted local journal. Bind a precomputed set to the actual acceptance
before using it. The caller verifies the source and unique use of each key.
"""
from typing import NamedTuple

MANUAL_ONLY = 1
INDEPENDENT = 2
UNKNOWN = MANUAL_ONLY | INDEPENDENT


class Movement(NamedTuple):
    key: tuple[int, int, int]  # worker, revision, movement
    threshold: int
    after: int
    before: int | None
    pending: bool | None


class Decision(NamedTuple):
    key: tuple[int, int, int] | None
    possible: int


def _valid(key):
    return type(key) is tuple and len(key)==3 and all(type(i) is int and i>0 for i in key)


def prepare(row):
    """Does an automatic request have independent grounds for this lookup?"""
    if (type(row) is not Movement or not _valid(row.key)
            or type(row.threshold) is not int or row.threshold<=0
            or type(row.after) is not int or row.after<0
            or (row.before is not None and
                (type(row.before) is not int or row.before<row.after))
            or row.pending is not None and type(row.pending) is not bool):
        return Decision(None,UNKNOWN)
    if row.after>=row.threshold or row.pending or (
            row.before is not None and row.before<row.threshold):
        return Decision(row.key,MANUAL_ONLY)
    if row.before is None or row.pending is None:
        return Decision(row.key,UNKNOWN)
    return Decision(row.key,INDEPENDENT)


def accept(decision, key):
    """Match a fresh, trusted acceptance to the earlier evidence."""
    if (type(decision) is Decision and type(decision.possible) is int
            and decision.possible in (MANUAL_ONLY, INDEPENDENT)
            and _valid(decision.key) and _valid(key) and decision.key==key):
        return decision.possible
    return UNKNOWN
