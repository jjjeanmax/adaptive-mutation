"""Passive per-scope evidence for expiry of a repeated singleton.

Only equality of client slots matters. No session role, reference time or
phase transition graph is an input. An uncertain reply retains every class.
"""
from dataclasses import dataclass

from phase_monitor import STEP, FIRST, LAST, require
from phase_return_snapshot import validate_part
from phase_dual import DELAY, UNKNOWN

NAMES = ('quiet', 'rhythm', 'history', 'eight', 'count')
LINK = 25_000_000
BREAK = 200_000_000


@dataclass(frozen=True)
class Run:
    stamp: int = -1
    width: int = 0
    pairs: int = 0

    def append(self, stamp):
        require(stamp > self.stamp)
        gap = stamp - self.stamp
        if not self.width or gap > BREAK:
            return Run(stamp, 1, 0)
        if gap >= LINK:
            return Run(stamp, 1, self.pairs if self.width == 2 else 0)
        if self.width == 1:
            return Run(stamp, 2, self.pairs+1)
        return Run(stamp, 3, 0)

    def support(self, end):
        return self.pairs if self.width == 2 and end-self.stamp <= BREAK else 0


@dataclass(frozen=True)
class Slot:
    last: tuple = None
    run: Run = Run()

    def update(self, part, end):
        if part is None:
            return self
        valid = validate_part(part, end, self.last)
        if valid is None:
            return None
        count, tail, _ = valid
        step = count - (self.last[0] if self.last else 0)
        if not step:
            return Slot(valid, self.run)
        # A hole beyond the retained tail destroys any earlier run.
        run = Run() if step > len(tail) else self.run
        for stamp, _ in tail[-step:]:
            run = run.append(stamp)
        return Slot(valid, run)


def decide(slots, end, phase, previous):
    out = dict.fromkeys(NAMES, phase)
    if phase not in (1, 4) or phase != previous:
        return out
    a, b = (s.run for s in slots)
    if max(a.stamp, b.stamp) < end-STEP:
        out['quiet'] = UNKNOWN
    i, j = a.support(end), b.support(end)
    if i == j or max(i, j) < 2:
        return out
    leader = a if i > j else b
    if leader.pairs >= 16:
        out['count'] = UNKNOWN
    if end-leader.stamp >= STEP:
        out['rhythm'] = UNKNOWN
        if leader.pairs >= 8:
            out['eight'] = UNKNOWN
        if leader.pairs >= 16:
            out['history'] = UNKNOWN
    return out


class Rhythm:
    """One message per request. A contradictory packet disables the auxiliary test."""
    def __init__(self):
        self.state = {}

    def step(self, ids, tick, frame, phase, final):
        require(type(ids) is tuple and len(ids) == 2 and all(type(v) is str and v for v in ids)
                and type(tick) is int and FIRST <= tick <= LAST and type(final) is bool
                and (tick < LAST or final) and type(phase) is int and 0 <= phase <= UNKNOWN)
        last, slots, previous = self.state.get(ids, (FIRST-1, (Slot(), Slot()), UNKNOWN))
        require(last+1 == tick)
        end = tick*STEP-DELAY
        out = dict.fromkeys(NAMES, phase)
        if slots and frame is not None:
            if (type(frame) is dict and frame.keys() == {'until','parts'} and
                    type(frame['until']) is int and frame['until'] == end and
                    type(frame['parts']) is list and len(frame['parts']) == 2):
                proposed = tuple(s.update(part,end) for s,part in zip(slots,frame['parts'],strict=True))
                slots = proposed if all(proposed) else None
                if slots and all(p is not None for p in frame['parts']):
                    out = decide(slots,end,phase,previous)
            else:
                slots = None
        if final:
            self.state.pop(ids,None)
        else:
            self.state[ids] = tick, slots, phase
        return out

    def update(self, ids, tick, frame, fresh, final):
        """Use only the scoped baseline from this request, not a held reply."""
        return self.step(ids,tick,frame,fresh,final)['history']
