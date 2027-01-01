"""Passive two-lane monitor with loss confined to client callbacks.

Serial numbers on the merged stream must be assigned upstream. Only use
recover=True if registration headers and their status records are complete.
A missing client callback has unknown lane and status. Reconstruct the
possible callback *observations*, not any single guessed assignment.
"""
from copy import copy
from phase_stream453 import MASKS, Stream
from phase_request_graph402 import ALL


def _fork(s):
    branch = copy(s)
    branch._pending = copy(s._pending)
    # Pending replaces its set on every update. Lane histories are immutable
    # tuples and frozensets, shared only until an enclosing attribute changes.
    branch._lanes = tuple(copy(line) for line in s._lanes)
    return branch


def _state(s):
    return (s.next_serial, s._op, s._pending.serial, frozenset(s._pending.states),
            tuple((h.short,h.h,h.kinds,h.coarse,h.typed) for h in s._lanes))


class Restore:
    """All active hypotheses see exactly the same ordered input prefix."""
    def __init__(self, rule, *, recover=False, limit=128, method="joint"):
        if (type(recover) is not bool or type(limit) is not int
                or not 1<=limit<=128 or method not in MASKS):
            raise ValueError("invalid mode, limit or rule")
        self.rule, self.recover, self.limit = rule,recover,limit
        self.index = MASKS.index(method)
        self.reset(0,confirmed_idle=True)

    def reset(self, serial, *, confirmed_idle):
        self._states = ()
        root = Stream(self.rule,collapse=True)
        root.reset(serial,confirmed_idle=confirmed_idle)
        self._states = (root,)
        self.peak = 1
        self.lost = self.overflow = 0

    @property
    def size(self):
        return len(self._states)

    @property
    def idle(self):
        return bool(self._states) and all(s.idle for s in self._states)

    def _merge(self, branches):
        states = {}
        for candidate in branches:
            if candidate.valid:
                states.setdefault(_state(candidate),candidate)
                if len(states)>self.limit:
                    self.overflow += 1
                    self._states = ()
                    return False
        self._states = tuple(states.values())
        self.peak = max(self.peak,len(states))
        return bool(self._states)

    @staticmethod
    def _step(states, serial):
        for state in states:
            # At most two outstanding registrations per compatible assignment.
            possibilities = {(j,item[2]) for pair in state._pending.states
                             for j,item in enumerate(pair) if item is not None}
            for lane,code in sorted(possibilities):
                path = _fork(state)
                if path.finish(serial,lane,code):
                    yield path

    def _ready(self, serial):
        if not self._states:
            return False
        start = self._states[0].next_serial
        if (type(serial) is not int or not start<=serial<=start+2 or
                (serial!=start and not self.recover)):
            self._states = ()
            return False
        for n in range(start,serial):
            self.lost += 1
            if not self._merge(self._step(self._states,n)):
                return False
        return True

    def issue(self, serial, op):
        if not self._ready(serial):
            return ALL,ALL
        a = b = 0
        live = []
        for state in self._states:
            x,y,_ = state.issue(serial,op)
            if state.valid:
                a |= x[self.index]
                b |= y[self.index]
                live.append(state)
        self._states = tuple(live)
        return (a,b) if live else (ALL,ALL)

    def observe(self, serial, code):
        # No client completion between atomic halves of one registration.
        self._states = tuple(s for s in self._states if s.observe(serial,code))
        return bool(self._states)

    def finish(self, serial, lane, code):
        if not self._ready(serial):
            return False
        live = tuple(s for s in self._states if s.finish(serial,lane,code))
        if len(live)>1:
            return self._merge(live)
        self._states = live
        return bool(live)
