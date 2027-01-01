"""Passive application forecasts at actual dequeue, never a phase or permission."""
from typing import NamedTuple
from phase_replica_need428 import Need, estimate

RULES = ('debt', 'local', 'bound', 'grant', 'receipt', 'owner', 'simple', 'joined')


class Dispatch(NamedTuple):
    need: Need
    revision: int
    grant: tuple | None
    receipt: tuple | None


def forecast(event):
    """Two complete local cell sets with a trusted current generation.

    A zero cell set is an observed absence of ownership. None is missing.
    All arguments concern one worker in one operation. No cross-job cache.
    """
    unknown = (None,) * len(RULES)
    if type(event) is not Dispatch:
        return unknown
    view, current, grant, receipt = event
    debt, bound = estimate(view)
    if debt is None or type(current) is not int or current <= 0:
        return unknown
    fresh = []
    for msg in (grant, receipt):
        if msg is None:
            fresh.append(None)
            continue
        if (type(msg) is not tuple or len(msg) != 2 or type(msg[0]) is not int
                or not 0 < msg[0] <= current or type(msg[1]) is not int
                or not 0 <= msg[1] <= 3):
            return unknown
        fresh.append(msg[1] if msg[0] == current else None)
    cells = sum(1 << i for i,v in enumerate(view.replicas) if v < view.source)
    owed = cells & view.local[1] if view.local and view.local[0] == view.source else 0
    candidates = set(fresh) - {None}
    owner = candidates.pop() if len(candidates) == 1 else None
    def applicable(mask):
        return None if mask is None else bool(owed & mask)
    return (debt, bool(owed), bound, applicable(fresh[0]), applicable(fresh[1]),
            None if owner is None else bool(owner),
            None if owner is None else bool(owner and owed), applicable(owner))
