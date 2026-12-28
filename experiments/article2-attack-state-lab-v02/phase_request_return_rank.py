"""Passive two-line inference with relative ranks of previously finished work.

Caller supplies strictly ordered returns of the same anonymous serial clients.
All competing assignments remain possible. No role, absolute timestamp, raw
identifier, current result or reference label is a model input. No actuation.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_handler_history import (ALL, COUNT, SCALE, WIDTH, HandlerPhase,
                                           signature)
from phase_request_two_lines import (DEPTH, GAP, METHOD, Alternatives, append,
                                     apply, merge, status_ok, tree, winner)


class History(NamedTuple):
    history: tuple = ()
    last: int = -1
    pending: int = 0
    received: int = -1
    pauses: tuple = ()


PAD = (-1, -1, -1, -1)
N = WIDTH + len(PAD)
NO_SCORES = ()


def previous(h, at):
    return h.history if 0 <= h.last < at <= h.last + GAP else ()


def available(h, at):
    return h.last >= 0 and h.last <= h.received < at <= h.last + GAP


def rank(h, other, at, quantum):
    if not available(h, at):
        return PAD
    gap = (at - h.received) // quantum
    delays = tuple(p // quantum for p in h.pauses)
    newer = -1
    if available(other, at):
        age = (at - other.received) // quantum
        newer = (gap < age) - (gap > age) + 1
    return len(delays), sum(x < gap for x in delays), delays.count(gap), newer


def features(state, at, verb, service, kind, quantum=1):
    if type(quantum) is not int or quantum <= 0:
        raise ValueError('bad clock quantum')
    return tuple(None if h.pending else
                 signature(previous(h, at), verb, service, kind)
                 + rank(h, state[1-i], at, quantum) for i, h in enumerate(state))


def advance(h, at, signal, pending):
    pauses = ((*h.pauses, at-h.received)[-4:] if available(h, at) else ())
    # Coarse clocks may collapse serial registrations into the same group.
    # Retain them only for the next group. Do not invent a within-tick pause.
    history = h.history if h.last == at else previous(h, at)
    return History((*history, signal)[-DEPTH:], at, pending, -1, pauses)


class Histories(Alternatives):
    """Past responses constrain the admissible assignments, never the forecasts."""
    def __init__(self, capacity=256):
        super().__init__(capacity)
        self.states = {(History(), History())}

    def issue(self, at, verb, service, kind):
        if not self.advance(at):
            return ()
        if (type(verb) is not str or verb not in METHOD or type(service) is not int
                or service < 0 or type(kind) is not int or not 0 <= kind < COUNT):
            return self.stop('input')
        states = tuple(s for s in self.states if not all(h.pending for h in s))
        if not states:
            return self.stop('overlap')
        self.open = states, at, verb, service, kind
        return states

    def close(self, status):
        if self.open is None or status is not None and not status_ok(status):
            return self.stop('status')
        states, at, verb, site, kind = self.open
        self.open = None
        code = 0 if status is None else 1 if status < 300 and status >= 200 else 2
        signal = METHOD[verb], code, site*COUNT + kind
        updated = {append(s, i, advance(h, at, signal, status or -1))
                   for s in states for i, h in enumerate(s) if not h.pending}
        if len(updated) > self.capacity:
            return self.stop('capacity')
        self.states = updated
        return True

    def returned(self, at, lane, status):
        if not self.advance(at):
            return False
        if type(lane) is not int or lane not in (0, 1) or not status_ok(status):
            return self.stop('return')
        possible = {append(s, lane, s[lane]._replace(pending=0, received=at))
                    for s in self.states if s[lane].pending in (-1, status)}
        if not possible:
            return self.stop('conflict')
        self.states = possible
        return True


def options(states, at, verb, service, kind, quantum=1):
    return {features(s, at, verb, service, kind, quantum) for s in states}


def supported(x):
    return any(any(x[p+1:p+COUNT]) for p in range(WIDTH-4*COUNT, WIDTH, COUNT))


def margins(scores):
    """Smallest deficit of each class over possible histories."""
    if not scores:
        return (0,)*6
    return tuple(min(max(s)-s[q] for s in scores) for q in range(6))


def region(scores, limits):
    if (not scores or type(limits) not in (list, tuple) or len(limits) != 6
            or any(type(v) is not int or not 0 <= v <= SCALE for v in limits)):
        return ALL
    return sum(1 << q for q, d in enumerate(margins(scores)) if d <= limits[q])


def quantile(values):
    if not values:
        return SCALE
    return sorted(values)[(19*len(values)+19)//20-1]


def select(scores, threshold):
    return apply(merge(winner(s) for s in scores), threshold) if scores else ALL


class Phase:
    """Hold phase estimates fixed. Only the previous-return attribution changes."""
    def __init__(self, baseline, learned):
        self.base = HandlerPhase(baseline)
        self.attribution = tree(learned, 2, 2*N)

        @lru_cache(maxsize=16384)
        def predict(a, b, use_rank):
            if a is None or b is None:
                return self.base.phase((a if b is None else b)[:WIDTH])
            x, y = a[:WIDTH], b[:WIDTH]
            left, right = self.base.phase(x), self.base.phase(y)
            if use_rank and (a[WIDTH:] != PAD or b[WIDTH:] != PAD):
                w = self.attribution(a+b)[1] + self.attribution(b+a)[0]
            else:
                w = self.base.owner(x+y)[1] + self.base.owner(y+x)[0]
            return tuple((v*w + u*(2*SCALE-w))//(2*SCALE)
                         for v, u in zip(left, right, strict=True))
        self._predict = predict

    def scores(self, candidates, kind, use_rank=True):
        if type(use_rank) is not bool or not candidates:
            return NO_SCORES
        out = set()
        for a, b in candidates:
            if a is None and b is None:
                return NO_SCORES
            if not kind and any(x is not None and not supported(x) for x in (a, b)):
                return NO_SCORES
            out.add(self._predict(a, b, use_rank))
        return tuple(sorted(out))

    def estimate(self, candidates, kind, *, use_rank=True, threshold=50, limits=None):
        scores = self.scores(candidates, kind, use_rank)
        return select(scores, threshold) if limits is None else region(scores, limits)
