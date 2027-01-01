"""Bound what a recipient can infer from local aggregate replies.

Six binary objects, reports of a majority among three, no side information
unless already reflected in the initial candidate set. This guard assumes a
single trusted, serial service and a single immutable data snapshot.
"""
from functools import lru_cache
from itertools import combinations
from threading import Lock

DOMAIN = (1 << 64)-1
COLUMNS = tuple(sum(1 << x for x in range(64) if x & (1 << j)) for j in range(6))
REPORTS = {q:(COLUMNS[a]&COLUMNS[b]) | (COLUMNS[a]&COLUMNS[c]) |
             (COLUMNS[b]&COLUMNS[c]) for q in combinations(range(6),3) for a,b,c in (q,)}


def check(q):
    if (type(q) is not tuple or len(q)!=3 or any(type(v) is not int for v in q)
            or q not in REPORTS):
        raise ValueError('invalid report')


def intact(candidates):
    return all(candidates & col and candidates & ~col for col in COLUMNS)


@lru_cache(maxsize=8192)
def possible(candidates, requests):
    if not requests:
        return intact(candidates)
    test = REPORTS[requests[0]]
    return all(possible(subset,requests[1:]) for subset in
               (candidates & test,candidates & ~test) if subset)


class Guard:
    """Hold the same instance across all aliases and task IDs for the audience."""
    def __init__(self, snapshot, reserved=()):
        if snapshot is None or type(reserved) is not tuple or len(reserved)>3:
            raise ValueError('invalid scope')
        for q in reserved:
            check(q)
        if not possible(DOMAIN,reserved):
            raise ValueError('requests incompatible with protection')
        self._states = DOMAIN
        self._reserved = reserved
        self._snapshot = snapshot
        self._lock = Lock()

    def release(self, snapshot, query, evaluate):
        check(query)
        with self._lock:
            if snapshot is not self._snapshot or not self._states:
                return None
            # Decide before seeing the current value, including the refusal channel.
            tests = (query,)+tuple(q for q in self._reserved if q!=query)
            if not possible(self._states,tests):
                return None
            value = evaluate(query)
            if type(value) is not int or value not in (0,1):
                raise ValueError('invalid reply')
            rows = REPORTS[query]
            self._states &= rows if value else ~rows
            if not self._states:
                raise ValueError('inconsistent snapshot')
            return value
