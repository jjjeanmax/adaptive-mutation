"""Passive diagnostic for an authenticated snapshot of a closed catalogue.

The local dispatcher merges three demands. The receiver can use a result
even if its own demand alone would not have triggered the shared read.
These outputs describe use, never incident membership or authorisation.
"""
from typing import NamedTuple


CHECK = 1     # confirm a known link
EXPAND = 2    # extend the map
BOTH = CHECK | EXPAND
ALL = 7


class Slot(NamedTuple):
    demand: int
    priority: tuple[int, int]  # remaining benefit for each possible reply
    known: frozenset[int] | None
    active: bool = True


class Snapshot(NamedTuple):
    generation: int
    slots: tuple[Slot, Slot, Slot]
    budget: int
    replies: tuple[int, int]


class Evidence(NamedTuple):
    starts: tuple[int, ...]       # minimal sufficient subsets, bit masks
    uses: tuple[tuple[tuple[int, ...], ...], ...]  # [reply][recipient]
    required: int                # intersection of all starts
    owner: int                   # possible recipients, bit union
    heaviest: int
    essential: int
    subset: int


UNKNOWN = Evidence((), (), 0, 0, BOTH, BOTH, BOTH)


def valid(view, generation):
    def natural(x):
        return type(x) is int and x >= 0
    return (type(view) is Snapshot and natural(generation) and natural(view.generation)
            and generation == view.generation and natural(view.budget)
            and type(view.slots) is tuple and len(view.slots) == 3
            and type(view.replies) is tuple and len(view.replies) == 2
            and all(natural(x) for x in view.replies) and len(set(view.replies)) == 2
            and all(type(s) is Slot and natural(s.demand) and type(s.active) is bool
                    and type(s.priority) is tuple and len(s.priority) == 2
                    and all(natural(x) for x in s.priority)
                    and (s.known is None or (type(s.known) is frozenset
                                             and all(natural(x) for x in s.known)))
                    for s in view.slots))


def _minimal(outcomes):
    """No monotonicity assumption on who receives the reply."""
    return tuple(m for m in outcomes if not any(n != m and n & m == n for n in outcomes))


def _best(weights):
    top = max(weights.values(), default=0)
    return sum(1 << i for i, v in weights.items() if v == top and v > 0)


def _use(view, names, column):
    if not names:
        return BOTH
    mask = 0
    for i, slot in enumerate(view.slots):
        if names & (1 << i):
            if slot.known is None:
                return BOTH
            mask |= CHECK if view.replies[column] in slot.known else EXPAND
    return mask


def direct(view, generation):
    """Simple control. A tie is unresolved, as is an unassigned outcome."""
    if not valid(view, generation):
        return BOTH
    active = {i: s for i, s in enumerate(view.slots) if s.active}
    if sum(s.demand for s in active.values()) < view.budget:
        return BOTH
    votes = [_best({i: s.priority[j] for i, s in active.items()}) for j in (0, 1)]
    return _use(view, votes[0], 0) | _use(view, votes[1], 1)


def inspect(view, generation):
    if not valid(view, generation):
        return UNKNOWN
    active = {i: s for i, s in enumerate(view.slots) if s.active}
    space = sum(1 << i for i in active)
    starts = []
    outcomes = {}
    for mask in range(ALL + 1):
        if mask & ~space:
            continue
        selected = {i: s for i, s in active.items() if mask & (1 << i)}
        if sum(s.demand for s in selected.values()) < view.budget:
            continue
        starts.append(mask)
        outcomes[mask] = tuple(_best({i: s.priority[j] for i, s in selected.items()})
                               for j in (0, 1))
    if not starts:
        return UNKNOWN
    causes = _minimal(starts)
    needed = space
    for mask in causes:
        needed &= mask
    uses = tuple(tuple(_minimal([m for m in starts if outcomes[m][j] & (1 << i)])
                       for i in range(3)) for j in (0, 1))
    left, right = outcomes[space]
    heavy = _best({i: s.demand for i, s in active.items()})
    def both(ix):
        return _use(view, ix, 0) | _use(view, ix, 1)
    return Evidence(causes, uses, needed, left | right, both(heavy), both(needed),
                    _use(view, left, 0) | _use(view, right, 1))
