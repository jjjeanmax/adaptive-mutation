"""Passive task-local phase estimates. No access to labels or scenario clocks."""
from typing import NamedTuple

from phase_entry import UNKNOWN, decide

MODES = ('agree', 'combo')
STEP = 50_000_000
DUE = 250_000_000


class Estimate(NamedTuple):
    request: int
    code: int
    reason: str


def resolve(rule, history, samples, onset, previous_onset, confidence):
    """One through three ticks, including the requested one. None means still pending."""
    if rule not in MODES or len(samples) not in (1, 2, 3):
        raise ValueError('invalid rule or sample count')
    result = decide('agree', history, samples, onset)
    if rule == 'agree':
        return result
    if samples == (3,) and onset == 3:
        return 3
    if samples in ((3, 3), (UNKNOWN, 3)):
        return 3
    if (len(samples) == 3 and result == 4 and 4 not in (previous_onset, onset)
            and confidence < 950_000):
        return UNKNOWN
    return result


class Schedule:
    """Every requested tick has its own pending result. History is per task."""
    def __init__(self, mode='combo', offsets=(0, 1, 2, 3)):
        if (mode not in MODES or type(offsets) is not tuple or not offsets
                or any(type(i) is not int or i not in range(4) for i in offsets)
                or len(set(offsets)) != len(offsets)):
            raise ValueError('invalid request schedule')
        self.mode = mode
        self.offsets = offsets
        self.active = {}
        self.closed = set()

    def update(self, key, tick, current, onset, confidence, *, final=False, available=True):
        if (type(key) is not tuple or len(key) != 2 or not all(type(v) is str and v.strip() for v in key)
                or key in self.closed or type(tick) is not int or type(final) is not bool
                or type(available) is not bool or type(confidence) is not int
                or not 0 <= confidence <= 1_000_000
                or any(type(q) is not int or q not in range(7) for q in (current, onset))):
            raise ValueError('invalid observation')
        last, history, prior_onset, pending = self.active.get(key, (3, (), UNKNOWN, ()))
        if tick != last + 1:
            raise ValueError('tick out of order')
        if tick % 4 in self.offsets:
            pending += ((tick, history, ()),)
        issued, rest = [], []
        for start, before, earlier in pending:
            samples = earlier + (current,)
            if not available:
                issued.append(Estimate(start, UNKNOWN, 'missing_source'))
                continue
            q = resolve(self.mode, before, samples, onset, prior_onset, confidence)
            if q is None and not final:
                rest.append((start, before, samples))
            elif q is None:
                issued.append(Estimate(start, UNKNOWN, 'no_followup'))
            else:
                issued.append(Estimate(start, q, 'uncertain' if q == UNKNOWN else 'observed'))
        if final:
            self.active.pop(key, None)
            self.closed.add(key)
        elif available:
            self.active[key] = tick, history[-3:] + (current,), onset, tuple(rest)
        else:
            self.active[key] = tick, (), UNKNOWN, ()
        return issued
