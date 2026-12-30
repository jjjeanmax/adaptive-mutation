"""Passive context at first denial for a single verified serial task.

Only a reconciled authorization can produce O. Pass 200 for a grant and
401 for a denial. A missing authorization invalidates this generation.
Unknown ordinary POST routes have already been distinguished from O.
The caller discards the context on loss of task binding or order.
"""
from dataclasses import dataclass
from functools import lru_cache, reduce
from operator import and_, or_

import phase_request_marginal as m

BITS = (7, 3, 5, 6, 0)
CLEAR = frozenset((0,))


@lru_cache(maxsize=2048)
def _update(states, routes, success):
    possible = set()
    for i in m._members(routes):
        op = m.OPS[i]
        for ok in ((True, False) if success is None else (success,)):
            if ok and op in "CHJR":
                possible.add(0)
            else:
                bit = 4 if op == "D" and ok else (
                    1 if op == "C" and not ok else 2 if op == "X" and not ok else 0)
                possible.update(x | bit for x in states)
    return frozenset(possible)


@dataclass(frozen=True)
class Snapshot:
    states: frozenset
    denied: bool
    known: bool
    first: object
    last: object
    grant: object
    consecutive: int  # capped; only the comparison rule consumes this field

    def aligned(self, site):
        return (site is not None and site == self.grant and
                (not self.denied or self.first == self.last == self.grant))

    def predict(self, table, bits=7, *, union=True):
        if not self.known:
            return m.ALL
        if not self.denied:
            return table[bits][0]
        values = self.states if union else (reduce(and_, self.states),)
        return reduce(or_, (table[bits][1 + int(v & bits == bits)] for v in values))


class Context:
    """Read snapshot before the next request, consume it only for C."""

    def __init__(self, *, known_start=False):
        if type(known_start) is not bool:
            raise ValueError("start evidence required")
        self.known = known_start
        self.snapshot = None
        self.states = CLEAR
        self.denied = False
        self.first = self.last = None
        self.consecutive = 0

    def finish(self, op, status, *, method, site=None):
        routes = m.choices(method, op)
        if status is not None:
            m._check_status(status)
        if op == "O" and status not in (200, 401):
            raise ValueError("need a reconciled opening decision")
        self.snapshot = None
        if op == "O":
            if status == 401:
                if not self.denied:
                    self.first = site
                self.denied = True
                self.last = site
                self.consecutive = min(2, self.consecutive + 1)
                return
            snap = Snapshot(self.states, self.denied, self.known,
                            self.first, self.last, site, self.consecutive)
            self.__init__(known_start=True)
            self.snapshot = snap
            return
        self.consecutive = 0
        if not self.denied:
            self.states = _update(self.states, routes & ~m.OPEN,
                                  None if status is None else status == 200)


def fit(first, second):
    """Three cells per feature set: no denial, incomplete, present."""
    hist = {bits: [[[0]*6 for _ in range(2)] for _ in range(3)] for bits in BITS}
    for source, cohort in enumerate((first, second)):
        for stream in cohort:
            context = Context(known_start=True)
            for op, status, phase in stream:
                if type(phase) is not int or not 0 <= phase < 6:
                    raise ValueError("invalid phase")
                m._index(op)
                m._check_status(status)
                snap = context.snapshot
                if op == "C" and snap is not None:
                    value, = snap.states
                    for bits, cells in hist.items():
                        k = 1 + int(value & bits == bits) if snap.denied else 0
                        cells[k][source][phase] += 1
                if op == "O" and status != 200:
                    status = 401
                context.finish(op, status, method="POST" if op in "OHJ" else "GET")

    def decide(pair):
        a, b = pair
        counts = [x+y for x, y in zip(a, b)]
        mask = m._mask(counts)
        return mask | m._leaders(a) | m._leaders(b) if mask else m.ALL

    return {k: tuple(map(decide, cells)) for k, cells in hist.items()}, hist
