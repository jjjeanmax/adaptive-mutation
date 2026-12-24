"""Passive request scheduler with an optional earlier reply on corroboration.

No category, clock or label from a scenario enters the decision. A gap invalidates
all pending requests of the affected task. Uncertainty means the full phase set.
"""
from phase_entry import UNKNOWN, decide
from phase_schedule import Estimate

TARGETS = {'agree': (), 'three': (3,), 'four': (4,), 'both': (3,4), 'persistent': (3,4)}


class Early:
    def __init__(self, mode='agree'):
        if mode not in TARGETS:
            raise ValueError('invalid phase rule')
        self.mode = mode
        self.active = {}
        self.closed = set()

    def update(self, key, tick, current, onset, confidence, *, final=False, available=True):
        if (type(key) is not tuple or len(key) != 2
                or not all(type(v) is str and v.strip() for v in key) or key in self.closed
                or type(tick) is not int or type(final) is not bool or type(available) is not bool
                or type(confidence) is not int or not 0 <= confidence <= 1_000_000
                or any(type(v) is not int or v not in range(7) for v in (current,onset))):
            raise ValueError('invalid observation')
        last, history, pending = self.active.get(key,(3,(),()))
        if tick != last+1:
            raise ValueError('tick out of order')
        ready = (current in TARGETS[self.mode] and current == onset
                 and (self.mode != 'persistent' or history[-1:] == (current,)))
        replies, rest = [], []
        for start, prior, seen in pending + ((tick,history,()),):
            if not available:
                replies.append(Estimate(start,UNKNOWN,'missing_source'))
                continue
            samples = seen+(current,)
            if ready and (not seen or len(seen)==1 and seen[0] in (current,UNKNOWN)):
                phase = current
            else:
                phase = decide('agree',prior,samples,onset)
            if phase is None and not final:
                rest.append((start,prior,samples))
            elif phase is None:
                replies.append(Estimate(start,UNKNOWN,'no_followup'))
            else:
                reason = 'uncertain' if phase == UNKNOWN else 'observed'
                replies.append(Estimate(start,phase,reason))
        if final:
            self.active.pop(key,None)
            self.closed.add(key)
        else:
            self.active[key] = tick, history[-3:]+(current,) if available else (), tuple(rest)
        return replies
