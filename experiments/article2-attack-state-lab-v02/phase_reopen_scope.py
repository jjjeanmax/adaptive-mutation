"""Passive experiment 285R. An extra possibility never grants access.

Use one instance per isolated session, as in SourceAlternatives. The trusted
adapter supplies closed service records before the next request, unique
request IDs and non-recycled binding generations. Client rows may be lost.
A repeat is compatible with ordinary use, not proof of it.
"""
from typing import NamedTuple

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN
from phase_request_outcome_history import Note
from phase_request_source_alternatives import SourceAlternatives
from phase_request_two_lines import ALL, DEPTH, GAP


class Masks(NamedTuple):
    direct: int
    original: int
    uncertain: int
    possible: int


def unresolved(q, r, witness, checked):
    """Missing service status. Do not synthesize an application status."""
    return (q.method == 'POST' and q.kind == OPEN and checked is True
            and witness is False and r.token == q.token and r.status is None
            and r.after == q.before and r.joined is False)


class _Cycle(NamedTuple):
    service: int
    last: int
    read: bool
    repeated: bool
    waiting: bool
    history: tuple


def _contradiction(cycle, at, receipts, notes):
    # A missing receipt is allowed. A stale/conflicting claim about any
    # supporting action is not ignored, even after its binding rotated.
    for q, r, issued in cycle.history:
        rows = [s for s in receipts if s.token == q.token]
        reports = [s for s in notes if type(s) is Note and s.token == q.token]
        if len(rows) > 1 or len(reports) > 1:
            return True
        if rows:
            s = rows[0]
            if (type(s) is not Seen or s.after != r.after or type(s.stamp) is not int
                    or not issued <= s.stamp < at):
                return True
        if reports:
            n = reports[0]
            if (n.before != q.before or n.after != r.after or n.ok is not (r.status == 200)
                    or type(n.returned) is not int or type(n.received) is not int
                    or not issued <= n.returned <= n.received < at
                    or (rows and rows[0].stamp != n.returned)):
                return True
    return False


class _Repetition:
    """Track only affirmative closes in one connected chain per binding."""
    def __init__(self):
        self.by_key = {}
        self.last = -1
        self.pending = None

    def begin(self, at, q, receipts, notes, notice, change):
        self.pending = None
        if at <= self.last or notice is not None or change is not None:
            self.by_key.clear()
            self.last = at
            return False
        self.last = at
        for key, state in tuple(self.by_key.items()):
            if (at - state.last > GAP or len(state.history) >= DEPTH
                    or _contradiction(state, at, receipts, notes)):
                self.by_key.pop(key)
        state = self.by_key.pop(q.before, None)
        if state and state.service != q.service:
            state = None
        self.pending = at, q, state
        if state is None:
            return False
        if q.method == 'POST' and q.kind == OPEN:
            return state.read
        return (q.method == 'GET' and q.kind == CATALOG
                and state.repeated and not state.waiting)

    def close(self, r, witness, checked):
        pending, self.pending = self.pending, None
        if pending is None:
            return
        at, q, state = pending
        if r.joined or q.token != r.token:
            return
        prior = state.history if state else ()
        history = prior + ((q, r, at),)
        if q.method == 'POST' and q.kind == OPEN:
            if (r.status == 200 and checked is True and witness is True
                    and q.before != r.after):
                repeated = bool(state and state.read)
                self.by_key[r.after] = _Cycle(q.service, at, False, repeated, False,
                                             history if repeated else history[-1:])
            elif (state and state.read and q.before == r.after
                  and ((r.status == 409 and witness is None)
                       or (r.status in (None, 401) and witness is not True))):
                self.by_key[r.after] = state._replace(last=at, waiting=True, history=history)
        elif (state and not state.waiting and q.method == 'GET' and q.kind == CATALOG
              and r.status == 200 and witness is None and q.before == r.after):
            self.by_key[r.after] = state._replace(last=at, read=True, history=history)


class ReopenScope:
    """Two copies keep the original and the relaxed interpretations isolated."""
    def __init__(self, model, rules):
        self.original = SourceAlternatives(model, rules)
        self.relaxed = SourceAlternatives(model, rules)
        self.repeat = _Repetition()
        self.pending = None
        self.broken = False

    def estimate(self, at, q, receipts=(), *, notes=(), notice=None, change=None):
        if self.broken or self.pending is not None or type(q) is not Call:
            self.broken = True
            return Masks(ALL, ALL, ALL, ALL)
        a, b = [v.estimate(at, q, receipts, notes=notes, notice=notice, change=change)
                for v in (self.original, self.relaxed)]
        if self.original.broken or self.relaxed.broken:
            self.broken = True
            return Masks(ALL, ALL, ALL, ALL)
        self.pending = q
        alternative = a.possible | b.possible
        supported = self.repeat.begin(at, q, receipts, notes, notice, change)
        return Masks(a.direct, a.possible, alternative, alternative | int(supported))

    def close(self, result, witness=None, *, size=None, access_source=False):
        q, self.pending = self.pending, None
        if self.broken or q is None or type(result) is not Result:
            self.broken = True
            return
        self.original.close(result, witness, size=size, access_source=access_source)
        trust = False if unresolved(q, result, witness, access_source) else access_source
        self.relaxed.close(result, witness, size=size, access_source=trust)
        if self.original.broken or self.relaxed.broken:
            self.broken = True
            return
        self.repeat.close(result, witness, access_source)
