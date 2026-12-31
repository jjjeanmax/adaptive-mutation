"""Passive estimate of applying at least one outstanding replica update.

One snapshot covers two workers and two cells. A claim is a version and a
set of destination cells, with None for a withdrawn claim. The first claim
belongs to the current operation by local queue binding, not by a user ID.
No inference about phase, exclusive purpose or authority follows.
"""
from typing import NamedTuple


class Need(NamedTuple):
    source: int
    replicas: tuple
    local: tuple | None
    other: tuple | None
    complete: bool


def _version(x):
    return type(x) is int and x > 0


def _claim(x):
    return x is None or (type(x) is tuple and len(x) == 2 and _version(x[0])
                         and type(x[1]) is int and 1 <= x[1] <= 3)


def estimate(view):
    """Return (any outstanding cell, local contribution), None if unresolved.

    The second answer is conditional on stability until application. An
    independent later cancellation or replacement can falsify the forecast.
    """
    if (type(view) is not Need or type(view.complete) is not bool or not _version(view.source)
            or type(view.replicas) is not tuple or len(view.replicas) != 2
            or not all(_version(v) and v <= view.source for v in view.replicas)
            or not _claim(view.local) or not _claim(view.other)):
        return None, None
    owed = sum(1 << i for i,v in enumerate(view.replicas) if v < view.source)
    if not view.complete:
        return bool(owed), None

    def eligible(claim):
        return owed & claim[1] if claim and claim[0] == view.source else 0

    local, other = eligible(view.local), eligible(view.other)
    if not local:
        return bool(owed), False
    if local & ~other:
        return True, True
    return True, None
