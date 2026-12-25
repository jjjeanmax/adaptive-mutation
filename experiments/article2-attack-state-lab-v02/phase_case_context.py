"""Passive context for the first observation of each case in ONE organization.

Call observe once per timestamp, with all simultaneous first observations.
No labels, case numbers, outcomes, or later events are stored in the history.
The result describes incident-level evidence only, never a task phase.
"""
from collections import deque
from typing import NamedTuple


class Observation(NamedTuple):
    signature: tuple
    objects: frozenset


def compatible(code, complete):
    """Bounds when entire earlier observations can be absent, never forged."""
    if type(code) is not int or code not in range(4) or type(complete) is not bool:
        return (0, 1, 2, 3)
    if complete or code == 0:
        return (code,)
    return tuple(range(code, 4))


BP_ONLY, TP_ONLY, BOTH = 1, 2, 3


def verdict(hits, n):
    if type(n) is not int or type(hits) is not int or n <= 0 or not 0 <= hits <= n:
        return BOTH
    if 20 * hits >= 19 * n:
        return TP_ONLY
    if 20 * hits <= n:
        return BP_ONLY
    return BOTH


def guarded(code, rates, *, complete):
    """Union of answers over plausible histories, never infer from a missing rate."""
    result = 0
    for level in compatible(code, complete):
        result |= verdict(*rates.get(level, (0, 0)))
    return result


class History:
    def __init__(self, lag=0):
        if type(lag) is not int or lag < 0:
            raise ValueError('lag must be a nonnegative integer')
        self._lag = lag
        self._pending = deque()
        self._seen = {}
        self._last = None

    def _add(self, observation):
        sig, objects = observation
        for obj in objects:
            if self._seen.setdefault(obj, sig) != sig:
                # Two distinct signatures imply a mismatch for any future one.
                self._seen[obj] = None

    def _code(self, observation):
        sig, objects = observation
        code = int(bool(objects))
        for obj in objects:
            if obj in self._seen:
                if self._seen[obj] != sig:
                    return 3
                code = 2
        return code

    def observe(self, tick, batch, *, omit=()):
        """Omitted positions still have a current reading. Drop only the update."""
        if type(tick) is not int or (self._last is not None and tick <= self._last):
            raise ValueError('group all simultaneous observations, in increasing order')
        items = tuple(batch)
        if any(not isinstance(item, Observation) or not isinstance(item.signature, tuple)
               or not item.signature or not isinstance(item.objects, frozenset) for item in items):
            raise ValueError('expected first observation with a nonempty signature')
        omitted = frozenset(omit)
        if any(type(i) is not int or not 0 <= i < len(items) for i in omitted):
            raise ValueError('invalid omitted position')
        while self._pending and self._pending[0][0] < tick:
            self._add(self._pending.popleft()[1])
        result = tuple(self._code(item) for item in items)
        for i, item in enumerate(items):
            if i not in omitted:
                self._pending.append((tick + self._lag, item))
        self._last = tick
        return result
