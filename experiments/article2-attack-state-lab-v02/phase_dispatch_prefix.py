"""Passive matching at a send boundary and retirement on serial task lines.

Requires a complete, ordered local stream of preparations, sends and returns.
Only the send-to-preparation association may be erased. Source serialization,
a fixed cohort, no hidden delegation and authenticated records are assumptions.
Neither withdrawal nor caller identity proves a phase or a successful action.
"""
from typing import NamedTuple


class Call(NamedTuple):
    session: int
    lane: int
    generation: int
    serial: int


class Answer(NamedTuple):
    call: Call | None
    phases: int


class Closed(NamedTuple):
    session: int
    through: tuple[int, ...]


def _natural(value):
    return type(value) is int and value >= 0


def _check(condition):
    if not condition:
        raise ValueError('incomplete or inconsistent local dispatch')


class Dispatch:
    """One synchronous call per lane. Discard after any protocol failure.

    The state set contains exactly the possible sets of outstanding calls
    already sent. No selected identity is inferred by arbitrary tie-breaking.
    """
    def __init__(self, session, width, *, complete, contained, limit=1024):
        _check(_natural(session) and _natural(width) and 1 <= width <= 64
               and _natural(limit) and limit > 0)
        self.session = session
        self.limit = limit
        self.active = [False] * width
        self.closed = [0] * width
        self.serial = [0] * width
        self.open = {}
        self.states = {0}
        self.valid = complete is True and contained is True
        self.last = -1

    def _begin(self, at):
        _check(self.valid)
        self.valid = False
        _check(_natural(at) and at > self.last)
        self.last = at

    def _job(self, lane, generation, active):
        _check(_natural(lane) and lane < len(self.active) and
               self.active[lane] is active and _natural(generation)
               and generation == self.closed[lane] + 1)

    def start(self, at, lane, generation):
        self._begin(at)
        self._job(lane, generation, False)
        self.active[lane] = True
        self.serial[lane] = 0
        self.valid = True

    def ready(self, at, call, method, mask):
        self._begin(at)
        _check(type(call) is Call and _natural(call.session) and call.session == self.session)
        self._job(call.lane, call.generation, True)
        _check(call.lane not in self.open and _natural(call.serial)
               and call.serial == self.serial[call.lane] + 1
               and _natural(method) and method < 2 and _natural(mask) and 1 <= mask <= 63)
        self.serial[call.lane] = call.serial
        self.open[call.lane] = (call, method, mask)
        self.valid = True

    def send(self, at, method, tag):
        self._begin(at)
        _check(_natural(method) and method < 2)
        _check(tag is None or (type(tag) is Call and all(map(_natural, tag))))
        states, possible, phases = set(), set(), 0
        for lane, (call, op, mask) in self.open.items():
            if op != method or (tag is not None and tag != call):
                continue
            bit = 1 << lane
            for old in self.states:
                if not old & bit:
                    states.add(old | bit)
                    _check(len(states) <= self.limit)
                    possible.add(call)
                    phases |= mask
        _check(states)
        self.states = states
        self.valid = True
        return Answer(next(iter(possible)) if len(possible) == 1 else None, phases)

    def returned(self, at, call):
        self._begin(at)
        _check(type(call) is Call and all(map(_natural, call))
               and call.lane in self.open and self.open[call.lane][0] == call)
        bit = 1 << call.lane
        self.states = {s ^ bit for s in self.states if s & bit}
        _check(self.states)
        del self.open[call.lane]
        self.valid = True

    def finish(self, at, lane, generation):
        """Only after observed resumption in the caller, never on a service return."""
        self._begin(at)
        self._job(lane, generation, True)
        _check(lane not in self.open)
        self.active[lane] = False
        self.closed[lane] = generation
        self.valid = True

    def snapshot(self):
        _check(self.valid)
        return Closed(self.session, tuple(self.closed))


class Retirement:
    """Use only received authenticated snapshots for one never-reused session.

    Return the newly retired generations as (lane, first, last) inclusive.
    Require a single ordered source. Older, dominated snapshots have no effect.
    Incomparable and foreign snapshots invalidate the receiver permanently.
    """
    def __init__(self, session, width):
        _check(_natural(session) and _natural(width) and 1 <= width <= 64)
        self.session = session
        self.seen = (0,) * width
        self.last = -1
        self.valid = True

    def ingest(self, received, snapshot):
        _check(self.valid)
        self.valid = False
        _check(_natural(received) and received >= self.last)
        _check(type(snapshot) is Closed and _natural(snapshot.session)
               and snapshot.session == self.session and type(snapshot.through) is tuple
               and len(snapshot.through) == len(self.seen) and all(map(_natural, snapshot.through)))
        new = snapshot.through
        _check(all(a <= b for a,b in zip(self.seen, new)) or
               all(a >= b for a,b in zip(self.seen, new)))
        self.last = received
        self.valid = True
        if new <= self.seen:
            return ()
        result = tuple((lane, lo + 1, hi) for lane, (lo, hi) in
                       enumerate(zip(self.seen, new)) if lo < hi)
        self.seen = new
        return result
