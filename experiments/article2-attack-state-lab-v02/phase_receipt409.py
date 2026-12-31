"""Prospective receipt in a closed four-field job. No claim about intent.

The caller owns all references throughout the lease and guarantees one copy
per destination. The first two objects are retained by one recipient. A
ready observation must precede the read. No wall clock, outcome, schedule,
or incident label is an input. An invalid lease conveys no information.
"""

from itertools import combinations
from types import MappingProxyType

NONE, RELATION, OBJECT = 1, 8, 32
ANY = NONE | RELATION | OBJECT
PAIRS = tuple(sum(1 << i for i in pair) for pair in combinations(range(4), 2))
PRIORS = (0, 1, 2, 4, 8)


def result(known):
    """What can be assembled? At most three known fields by construction."""
    if known & 3 == 3:
        return RELATION
    if known & 12 == 12:
        return OBJECT
    return NONE


def bounds(flags, previous):
    """Union over feasible completions of missing ownership observations.

    None in flags means a lost observation *within* a certified permutation.
    A missing prior is allowed, but still at most one word. A corrupt or
    out-of-contract observation disables refinement.
    """
    if len(flags) != 4 or any(x is not None and type(x) is not bool for x in flags):
        return ANY
    if previous is not None and (type(previous) is not int or previous not in PRIORS):
        return ANY
    histories = PRIORS if previous is None else (previous,)
    outcome = 0
    for incoming in PAIRS:
        if all(x is None or x == bool(incoming & (1 << i)) for i, x in enumerate(flags)):
            for past in histories:
                outcome |= result(incoming | past)
    return outcome or ANY


def possibilities(receipt):
    """An observed completed record does not exclude authorised work."""
    return receipt | NONE


def identify(originals, aliases, same):
    """Resolve the actual backing object even when integer handles differ."""
    if len(originals) != 4 or len(aliases) != 4:
        return None
    indices = []
    for alias in aliases:
        matches = [i for i, ref in enumerate(originals) if same(alias, ref)]
        if len(matches) != 1:
            return None
        indices.append(matches[0])
    if len(set(indices)) != 4:
        return None
    return tuple(i < 2 for i in indices)


class Lease:
    """Immutable alias bindings for one generation. No cached job predictions.

    Use a fresh identity token for every reopening, including handle reuse.
    The owner must close this lease before the first handle is released.
    """
    def __init__(self, generation, originals, aliases, same):
        self._active = False
        flags = identify(originals, aliases, same)
        if generation is not None and flags is not None and len(set(aliases)) == 4:
            self._generation = generation
            self._binding = MappingProxyType(dict(zip(aliases, flags)))
            self._active = True

    def close(self):
        self._active = False

    def predict(self, generation, ordered, previous):
        if (not self._active or generation is not self._generation
                or len(ordered) != 4 or len(set(ordered)) != 4):
            return ANY
        try:
            flags = tuple(self._binding[h] for h in ordered)
        except KeyError:
            return ANY
        return bounds(flags, previous)


def inspect(originals, ordered, previous, same):
    flags = identify(originals, ordered, same)
    return ANY if flags is None else bounds(flags, previous)
